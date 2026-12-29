use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tripwarden_core::{FileFacts, Sha256 as CoreSha256, Signature, Unexamined, WinPath};
use windows_sys::Win32::Foundation::{
    CERT_E_CHAINING, CERT_E_CRITICAL, CERT_E_EXPIRED, CERT_E_INVALID_NAME, CERT_E_INVALID_POLICY,
    CERT_E_ISSUERCHAINING, CERT_E_MALFORMED, CERT_E_PATHLENCONST, CERT_E_PURPOSE, CERT_E_REVOKED,
    CERT_E_ROLE, CERT_E_UNTRUSTEDCA, CERT_E_UNTRUSTEDROOT, CERT_E_UNTRUSTEDTESTROOT,
    CERT_E_VALIDITYPERIODNESTING, CERT_E_WRONG_USAGE, CRYPT_E_REVOKED, ERROR_BAD_PATHNAME,
    ERROR_DELETE_PENDING, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_NAME, ERROR_LOCK_VIOLATION,
    ERROR_NOT_FOUND, ERROR_NOT_READY, ERROR_OPERATION_ABORTED, ERROR_SHARING_VIOLATION,
    GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, NTE_BAD_SIGNATURE, NTSTATUS,
    STATUS_DELETE_PENDING, TRUST_E_BAD_DIGEST, TRUST_E_BASIC_CONSTRAINTS, TRUST_E_CERT_SIGNATURE,
    TRUST_E_COUNTER_SIGNER, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_FINANCIAL_CRITERIA,
    TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
    TRUST_E_SUBJECT_NOT_TRUSTED, TRUST_E_TIME_STAMP,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_BASIC_INFO, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FileBasicInfo, FileIdInfo,
    GetFileAttributesW, GetFileInformationByHandleEx, GetLongPathNameW, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::core::GUID;

#[cfg(windows)]
use crate::actions::{Reached, file::final_path};
use crate::facts_worker::FileStamp;
use crate::winpath::{is_local, patience};

/// `FSCTL_READ_FILE_USN_DATA`, whose module is not among those taken from `windows-sys`.
const FSCTL_READ_FILE_USN_DATA: u32 = 0x000900EB;

/// Maximum bytes read from a `:Zone.Identifier` alternate data stream.
const MAX_ZONE_IDENTIFIER_BYTES: u64 = 8 * 1024;

/// Streaming buffer size for SHA-256 hashing.
const HASH_BUFFER_SIZE: usize = 64 * 1024;

/// Larger files are not read: their hash and their signature stay unknown.
const MAX_EXAMINED_BYTES: u64 = 512 << 20;
/// Longest time spent reading one file; beyond it its hash and signature stay unknown.
const EXAMINE_TIME: Duration = Duration::from_secs(60);
/// `FSCTL_WRITE_USN_CLOSE_RECORD`, whose module is not among those taken from `windows-sys`.
const FSCTL_WRITE_USN_CLOSE_RECORD: u32 = 0x000900EF;

#[link(name = "ntdll")]
unsafe extern "system" {
    /// The status behind the last error of this thread, which says more than the error does.
    safe fn RtlGetLastNtStatus() -> NTSTATUS;
}

/// Facts gathered directly from Windows about a file on disk.
///
/// Any field that could not be determined is `None` (unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFileFacts {
    pub sha256: Option<[u8; 32]>,
    pub signature: Option<RawSignature>,
    pub from_internet: Option<bool>,
    pub hidden: Option<bool>,
    /// Set only for a file that is there and whose signature is not known.
    pub unexamined: Option<Unexamined>,
}

/// What Windows says about the signature of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawSignature {
    /// `signer` is `None` when the certificate name could not be read.
    Valid {
        signer: Option<String>,
    },
    /// Present, but the digest, the certificate chain or the trust decision is bad.
    Invalid,
    Absent,
}

/// Maps a raw signature into [`Signature`].
///
/// Returns `Signature::Microsoft` only when the signature is valid and issued by Microsoft;
/// an unevaluated signature, or a valid one with no readable signer, remains `None`.
pub fn map_signature(raw: Option<RawSignature>) -> Option<Signature> {
    match raw? {
        RawSignature::Absent => Some(Signature::Unsigned),
        RawSignature::Invalid => Some(Signature::Invalid),
        RawSignature::Valid { signer } => {
            let signer = signer?;
            if is_microsoft_signer(&signer) {
                Some(Signature::Microsoft)
            } else {
                Some(Signature::Trusted { signer })
            }
        }
    }
}

fn is_microsoft_signer(signer: &str) -> bool {
    matches!(
        signer.trim(),
        "Microsoft Corporation"
            | "Microsoft Windows"
            | "Microsoft Windows Publisher"
            | "Microsoft Windows Component Publisher"
            | "Microsoft Windows Hardware Compatibility Publisher"
            | "Microsoft Windows Early Launch Anti-malware Publisher"
    )
}

/// Where the held file `reached` really is, when that is not at `told`. `None` means that the
/// file is where `told` says and nothing else: the facts of a file whose place cannot be told
/// must not be sent with it.
#[cfg(windows)]
pub fn real_path_of(reached: &Reached, told: &str) -> Option<Box<WinPath>> {
    // The name comes from the handle, since the one it was opened by may be short. A disk
    // without a letter has none such, and some have none at all: the way it was reached then.
    // Windows names the file also when what is held is a stream of it.
    let last = reached.path.rsplit('\\').next().unwrap_or_default();
    let stream = last.find(':').map_or("", |at| &last[at..]);
    let real = match final_path(&reached.file) {
        Ok(real) if !reached.path.starts_with(r"\\?\Volume{") => real + stream,
        _ => reached.path.clone(),
    };
    let real = WinPath::new(real);
    (real != WinPath::new(told)).then(|| Box::new(real))
}

/// Converts [`RawFileFacts`] gathered from Windows into the shared [`FileFacts`] type.
pub fn to_file_facts(path: WinPath, raw: RawFileFacts) -> FileFacts {
    FileFacts {
        real_path: None,
        path,
        sha256: raw.sha256.map(CoreSha256),
        signature: map_signature(raw.signature),
        from_internet: raw.from_internet,
        hidden: raw.hidden,
        unexamined: raw.unexamined,
    }
}

/// Inspects `path` and returns its hash, signature status, Mark of the Web, and hidden status.
///
/// Missing or unreadable properties are returned as `None` rather than guessed.
pub fn file_facts(path: &Path) -> RawFileFacts {
    let mut facts = RawFileFacts {
        sha256: None,
        signature: None,
        from_internet: None,
        hidden: None,
        unexamined: None,
    };
    // Nothing gives up, so the facts are always complete.
    if let Some(read) = file_facts_unless(path, &mut || false) {
        facts = read;
    }
    facts
}

/// [`file_facts`], or `None` when `give_up` said so while the content was being read. It is
/// asked between one part of the content and the next, and can do something else meanwhile:
/// the time it takes is not counted.
pub fn file_facts_unless(path: &Path, give_up: &mut dyn FnMut() -> bool) -> Option<RawFileFacts> {
    // One limit for every open of this file that another program may hold up.
    patience::new_file();
    let file_attrs = query_file_attributes(path);
    let hidden = match file_attrs {
        Some(attrs) => check_hidden(path, attrs),
        None => None,
    };
    let from_internet = if file_attrs.is_some() {
        check_from_internet(path)
    } else {
        None
    };

    let unread = RawFileFacts {
        sha256: None,
        signature: None,
        from_internet,
        hidden,
        unexamined: None,
    };
    // A folder is not a file that could be examined.
    if file_attrs.is_some_and(|attrs| attrs & FILE_ATTRIBUTE_DIRECTORY != 0) {
        return Some(unread);
    }
    let left_unread = |why: Unexamined| {
        Some(RawFileFacts {
            unexamined: Some(why),
            ..unread.clone()
        })
    };
    // Any program can mark its file so: it must not pass for one that is not there.
    if file_attrs.is_some_and(crate::winpath::is_online_only) {
        return left_unread(Unexamined::Unreadable);
    }
    let mut file = match patience::bounded(|| open_to_read(path)) {
        Ok(file) => file,
        Err(err) if is_gone(&err) => return Some(unread),
        Err(err) => return left_unread(why_refused(&err)),
    };

    // The size first: reading what is over the limit would be time given to whoever made it.
    if file
        .metadata()
        .is_ok_and(|metadata| metadata.len() > MAX_EXAMINED_BYTES)
    {
        return left_unread(Unexamined::TooLarge);
    }
    let (sha256, refused) = match compute_sha256(&mut file, EXAMINE_TIME, give_up) {
        Hashed::Done(sha256) => (Some(sha256), None),
        Hashed::Unreadable(why) => (None, Some(why)),
        // Checking the signature would read it all once more.
        Hashed::TooLarge => return left_unread(Unexamined::TooLarge),
        Hashed::TooSlow => return left_unread(Unexamined::Unreadable),
        Hashed::GivenUp => return None,
    };
    if give_up() {
        return None;
    }
    let _ = file.seek(SeekFrom::Start(0));
    let signature = verify_signature(path, &mut file);
    let unexamined = map_signature(signature.clone())
        .is_none()
        .then(|| refused.unwrap_or(Unexamined::Unreadable));

    Some(RawFileFacts {
        sha256,
        signature,
        from_internet,
        hidden,
        unexamined,
    })
}

/// [`File::open`], telling a deleted file that others still have open from one that may not be
/// read: both are refused as denied.
fn open_to_read(path: &Path) -> io::Result<File> {
    File::open(path).map_err(|err| {
        if err.kind() == io::ErrorKind::PermissionDenied
            && RtlGetLastNtStatus() == STATUS_DELETE_PENDING
        {
            io::Error::from_raw_os_error(ERROR_DELETE_PENDING as i32)
        } else {
            err
        }
    })
}

/// Whether an open failed because there is no file.
pub(crate) fn is_gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(ERROR_INVALID_NAME | ERROR_BAD_PATHNAME | ERROR_NOT_READY | ERROR_DELETE_PENDING)
        )
}

/// Why a file that is there was not opened or read.
pub(crate) fn why_refused(error: &io::Error) -> Unexamined {
    match error.raw_os_error().map(|code| code as u32) {
        // Aborted: others held it up for all the time there was.
        Some(ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_OPERATION_ABORTED) => {
            Unexamined::Held
        }
        _ => Unexamined::Unreadable,
    }
}

/// Whether the file at `path` or its folder is hidden, without reading it.
pub(crate) fn hidden_now(path: &Path) -> Option<bool> {
    check_hidden(path, query_file_attributes(path)?)
}

/// Whether nothing has the file open for writing: a later write then leaves a new record in the
/// change journal.
pub(crate) fn no_writer(path: &Path) -> bool {
    patience::bounded(|| {
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(path)
    })
    .is_ok()
}

/// Makes the change journal close its record of the file at `path`, and returns the number of
/// the closing record; `None` where there is no journal. Without it, a file that some handle
/// keeps open gets no new record for a kind of change already noted, and keeps its number
/// while its content changes. It needs no right to read or write the file.
pub(crate) fn close_record(path: &Path) -> Option<i64> {
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(path)
        .ok()?;
    let mut number = 0i64;
    let mut len = 0u32;
    // SAFETY: the handle is open, the output has the size passed, and the call is synchronous.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_WRITE_USN_CLOSE_RECORD,
            ptr::null(),
            0,
            (&raw mut number).cast(),
            size_of::<i64>() as u32,
            &raw mut len,
            ptr::null_mut(),
        )
    } != 0;
    (done && len as usize == size_of::<i64>()).then_some(number)
}

/// What the signature of an open file says; `path` is its path, which catalog checks need.
/// The file is left at an arbitrary position.
pub(crate) fn signature_of(path: &Path, file: &mut File) -> Option<Signature> {
    file.seek(SeekFrom::Start(0)).ok()?;
    map_signature(verify_signature(path, file))
}

/// The identity of the file at `path` as it is now; only its attributes are read, which
/// works also while another program holds it locked.
pub(crate) fn file_stamp(path: &Path) -> Option<FileStamp> {
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(path)
        .ok()?;
    stamp_of(&file)
}

/// Which file an open one is and how it is: a later look that gives another says that it was
/// written, moved or replaced meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity(FileStamp);

impl Identity {
    /// Whether both are of one file, whatever was written to it meanwhile.
    pub fn same_file(&self, other: &Self) -> bool {
        self.0.id == other.0.id
    }
}

/// The [`Identity`] of the open file.
pub fn identity(file: &File) -> Option<Identity> {
    stamp_of(file).map(Identity)
}

/// [`file_stamp`] of a file that is already open.
pub(crate) fn stamp_of(file: &File) -> Option<FileStamp> {
    let meta = file.metadata().ok()?;
    let handle = file.as_raw_handle();
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: the handle is open and the structure has the size passed for this class.
    let basic_read = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            (&raw mut basic).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } != 0;
    let mut id = FILE_ID_INFO::default();
    // SAFETY: as above.
    let id_read = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } != 0;
    Some(FileStamp {
        size: meta.len(),
        modified: meta.modified().ok(),
        id: id_read.then_some((id.VolumeSerialNumber, id.FileId.Identifier)),
        changed: basic_read.then_some(basic.ChangeTime),
        usn: journal_number(file),
    })
}

/// The number of the last record about `file` in the change journal of its disk, which no
/// program can set; `None` where there is no journal. It does not need administrator rights.
fn journal_number(file: &File) -> Option<i64> {
    // The oldest and newest record versions understood here.
    let versions: [u16; 2] = [2, 3];
    let mut record = [0u8; 1024];
    let mut len = 0u32;
    // SAFETY: the handle is open, both buffers have the sizes passed, and the call is
    // synchronous.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_READ_FILE_USN_DATA,
            versions.as_ptr().cast(),
            size_of_val(&versions) as u32,
            record.as_mut_ptr().cast(),
            record.len() as u32,
            &raw mut len,
            ptr::null_mut(),
        )
    } != 0;
    let record = record.get(..len as usize).filter(|_| done)?;
    // `USN_RECORD_V2` and `_V3`: the major version at byte 4, then the number after the two
    // file identifiers, of 8 or 16 bytes each.
    let version = u16::from_le_bytes(record.get(4..6)?.try_into().ok()?);
    let at = match version {
        2 => 24,
        3 => 40,
        _ => return None,
    };
    let number = i64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?);
    // Zero: no record was ever written about it.
    (number > 0).then_some(number)
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// `path` without 8.3 short names (`C:\PROGRA~1`), so that one file always has one path.
/// Only local paths that may hold a short name touch the disk; when that fails, `path` is returned.
pub(crate) fn long_path(path: String) -> String {
    if !path.contains('~') || !is_local(&path) {
        return path;
    }
    let wide = to_wide_null(OsStr::new(&path));
    let mut buffer = vec![0u16; 1024];
    loop {
        let Ok(size) = u32::try_from(buffer.len()) else {
            return path;
        };
        // SAFETY: `wide` is NUL-terminated and `buffer` holds `size` characters.
        let len = unsafe { GetLongPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), size) } as usize;
        // Zero is a failure; a length beyond the buffer is the size needed.
        if len == 0 || len > 32 * 1024 {
            return path;
        }
        match buffer.get(..len) {
            Some(long) if len < buffer.len() => return String::from_utf16(long).unwrap_or(path),
            _ => buffer.resize(len + 1, 0),
        }
    }
}

/// The 8.3 name of `path`, or `None` on a disk that does not create them.
#[cfg(test)]
pub(crate) fn short_path(path: &Path) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let wide = to_wide_null(path.as_os_str());
    let mut buffer = [0u16; 1024];
    // SAFETY: `wide` is NUL-terminated and `buffer` is as long as stated.
    let len = unsafe { GetShortPathNameW(wide.as_ptr(), buffer.as_mut_ptr(), 1024) } as usize;
    let short = String::from_utf16(buffer.get(..len)?).ok()?;
    short.contains('~').then_some(short)
}

fn query_file_attributes(path: &Path) -> Option<u32> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let wide = to_wide_null(path.as_os_str());
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        None
    } else {
        Some(attrs)
    }
}

fn check_hidden(path: &Path, file_attrs: u32) -> Option<bool> {
    if (file_attrs & FILE_ATTRIBUTE_HIDDEN) != 0 {
        return Some(true);
    }

    let Some(parent) = path.parent() else {
        return Some(false);
    };
    if parent.as_os_str().is_empty() {
        let current_attrs = query_file_attributes(Path::new("."))?;
        return Some((current_attrs & FILE_ATTRIBUTE_HIDDEN) != 0);
    }
    // Volume roots (e.g. `C:\`) carry hidden+system attributes on NTFS by design.
    if parent.parent().is_none() {
        return Some(false);
    }

    let parent_attrs = query_file_attributes(parent)?;
    Some((parent_attrs & FILE_ATTRIBUTE_HIDDEN) != 0)
}

fn check_from_internet(path: &Path) -> Option<bool> {
    let mut ads_path = OsString::from(path.as_os_str());
    ads_path.push(":Zone.Identifier");

    let file = match patience::bounded(|| File::open(&ads_path)) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Some(false),
        Err(_) => return None,
    };

    let mut bytes = Vec::new();
    if file
        .take(MAX_ZONE_IDENTIFIER_BYTES)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return None;
    }

    let text = String::from_utf8_lossy(&bytes);
    parse_zone_identifier(&text)
}

fn parse_zone_identifier(text: &str) -> Option<bool> {
    let mut in_zone_transfer = false;
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_zone_transfer = line.eq_ignore_ascii_case("[ZoneTransfer]");
            continue;
        }
        if in_zone_transfer
            && let Some((key, value)) = line.split_once('=')
            && key.trim().eq_ignore_ascii_case("ZoneId")
        {
            return match value.trim().parse::<u32>() {
                Ok(3 | 4) => Some(true),
                Ok(0..=2) => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// How reading the content of a file for its hash ended.
enum Hashed {
    Done([u8; 32]),
    Unreadable(Unexamined),
    /// It grew beyond [`MAX_EXAMINED_BYTES`].
    TooLarge,
    /// Reading it took longer than allowed.
    TooSlow,
    GivenUp,
}

fn compute_sha256(
    file: &mut impl Read,
    limit: Duration,
    give_up: &mut dyn FnMut() -> bool,
) -> Hashed {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUFFER_SIZE];
    let mut length = 0u64;
    // Only the time of reading this file: `give_up` may do other work.
    let mut spent = Duration::ZERO;
    loop {
        if give_up() {
            return Hashed::GivenUp;
        }
        let begun = Instant::now();
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                length += n as u64;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Hashed::Unreadable(why_refused(&err)),
        }
        spent += begun.elapsed();
        if length > MAX_EXAMINED_BYTES {
            return Hashed::TooLarge;
        }
        if spent > limit {
            return Hashed::TooSlow;
        }
    }
    Hashed::Done(hasher.finalize().into())
}

struct WinTrustGuard {
    action: GUID,
    data: WINTRUST_DATA,
    verified: bool,
}

impl WinTrustGuard {
    fn new(data: WINTRUST_DATA) -> Self {
        Self {
            action: WINTRUST_ACTION_GENERIC_VERIFY_V2,
            data,
            verified: false,
        }
    }

    fn verify(&mut self) -> i32 {
        self.data.dwStateAction = WTD_STATEACTION_VERIFY;
        self.verified = true;
        // SAFETY: `self.action` and `self.data` are valid and any inner pointers outlive `self`.
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE as HWND,
                &mut self.action,
                (&mut self.data as *mut WINTRUST_DATA).cast(),
            )
        }
    }

    fn state_data(&self) -> HANDLE {
        self.data.hWVTStateData
    }
}

impl Drop for WinTrustGuard {
    fn drop(&mut self) {
        if self.verified {
            self.data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: closes the WinTrust state opened by the matching VERIFY call.
            unsafe {
                WinVerifyTrust(
                    INVALID_HANDLE_VALUE as HWND,
                    &mut self.action,
                    (&mut self.data as *mut WINTRUST_DATA).cast(),
                );
            }
        }
    }
}

struct CatAdminGuard(isize);

impl Drop for CatAdminGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was acquired from CryptCATAdminAcquireContext2.
            unsafe {
                CryptCATAdminReleaseContext(self.0, 0);
            }
        }
    }
}

struct CatInfoGuard {
    cat_admin: isize,
    cat_info: isize,
}

impl CatInfoGuard {
    fn new(cat_admin: isize) -> Self {
        Self {
            cat_admin,
            cat_info: 0,
        }
    }

    fn next(&mut self, hash: &[u8]) -> Option<isize> {
        let hash_len = u32::try_from(hash.len()).ok()?;
        // SAFETY: `cat_admin` and `hash` are valid; Windows releases any previous `cat_info`.
        let next = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                self.cat_admin,
                hash.as_ptr(),
                hash_len,
                0,
                &mut self.cat_info,
            )
        };
        self.cat_info = next;
        (next != 0).then_some(next)
    }
}

impl Drop for CatInfoGuard {
    fn drop(&mut self) {
        if self.cat_info != 0 {
            // SAFETY: `self.cat_info` is an active catalog handle belonging to `self.cat_admin`.
            unsafe {
                CryptCATAdminReleaseCatalogContext(self.cat_admin, self.cat_info, 0);
            }
        }
    }
}

fn base_wintrust_data(union_choice: u32, union_val: WINTRUST_DATA_0) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: ptr::null_mut(),
        pSIPClientData: ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: union_choice,
        Anonymous: union_val,
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: ptr::null_mut(),
        pwszURLReference: ptr::null_mut(),
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        pSignatureSettings: ptr::null_mut(),
    }
}

/// Meaning of a failed `WinVerifyTrust` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustFailure {
    /// The subject explicitly carries no signature of its own.
    Unsigned,
    /// The digest, the certificate chain or the trust decision is explicitly bad.
    Bad,
    /// The signature could not be evaluated.
    Unevaluated,
}

/// Classifies a non-zero `WinVerifyTrust` status; `last_error` is `GetLastError` after that call.
fn classify_trust_failure(status: i32, last_error: i32) -> TrustFailure {
    const UNSIGNED: [i32; 3] = [
        TRUST_E_NOSIGNATURE,
        TRUST_E_SUBJECT_FORM_UNKNOWN,
        TRUST_E_PROVIDER_UNKNOWN,
    ];
    const BAD: [i32; 26] = [
        TRUST_E_BAD_DIGEST,
        TRUST_E_BASIC_CONSTRAINTS,
        TRUST_E_CERT_SIGNATURE,
        TRUST_E_COUNTER_SIGNER,
        TRUST_E_EXPLICIT_DISTRUST,
        TRUST_E_FINANCIAL_CRITERIA,
        TRUST_E_SUBJECT_NOT_TRUSTED,
        TRUST_E_TIME_STAMP,
        NTE_BAD_SIGNATURE,
        CRYPT_E_REVOKED,
        CERT_E_CHAINING,
        CERT_E_CRITICAL,
        CERT_E_EXPIRED,
        CERT_E_INVALID_NAME,
        CERT_E_INVALID_POLICY,
        CERT_E_ISSUERCHAINING,
        CERT_E_MALFORMED,
        CERT_E_PATHLENCONST,
        CERT_E_PURPOSE,
        CERT_E_REVOKED,
        CERT_E_ROLE,
        CERT_E_UNTRUSTEDCA,
        CERT_E_UNTRUSTEDROOT,
        CERT_E_UNTRUSTEDTESTROOT,
        CERT_E_VALIDITYPERIODNESTING,
        CERT_E_WRONG_USAGE,
    ];

    if status == TRUST_E_NOSIGNATURE {
        // The same status is returned when the file could not be parsed; only the last error
        // tells an unsigned file apart from a failed evaluation.
        if UNSIGNED.contains(&last_error) {
            TrustFailure::Unsigned
        } else {
            TrustFailure::Unevaluated
        }
    } else if UNSIGNED.contains(&status) {
        TrustFailure::Unsigned
    } else if BAD.contains(&status) {
        TrustFailure::Bad
    } else {
        TrustFailure::Unevaluated
    }
}

/// Signature status once no matching catalog has verified the file.
fn unverified_catalog_verdict(
    saw_bad: bool,
    saw_unevaluated: bool,
    enumeration_completed: bool,
) -> Option<RawSignature> {
    if saw_unevaluated {
        None
    } else if saw_bad {
        Some(RawSignature::Invalid)
    } else if enumeration_completed {
        Some(RawSignature::Absent)
    } else {
        None
    }
}

/// Runs the verification and returns `None` on success.
fn verify_failure(guard: &mut WinTrustGuard) -> Option<TrustFailure> {
    let status = guard.verify();
    if status == 0 {
        return None;
    }
    // SAFETY: reads the thread-local error code set by the preceding WinVerifyTrust call.
    let last_error = unsafe { GetLastError() } as i32;
    Some(classify_trust_failure(status, last_error))
}

fn verify_signature(path: &Path, file: &mut File) -> Option<RawSignature> {
    let wide_path = to_wide_null(path.as_os_str());
    let file_handle = file.as_raw_handle() as HANDLE;

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide_path.as_ptr(),
        hFile: file_handle,
        pgKnownSubject: ptr::null_mut(),
    };

    let data = base_wintrust_data(
        WTD_CHOICE_FILE,
        WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
    );

    let mut guard = WinTrustGuard::new(data);
    match verify_failure(&mut guard) {
        None => {
            return Some(RawSignature::Valid {
                signer: extract_signer_name(guard.state_data()),
            });
        }
        Some(TrustFailure::Bad) => return Some(RawSignature::Invalid),
        Some(TrustFailure::Unevaluated) => return None,
        Some(TrustFailure::Unsigned) => {}
    }
    drop(guard);

    let _ = file.seek(SeekFrom::Start(0));
    verify_catalog_signature(&wide_path, file_handle)
}

fn verify_catalog_signature(wide_path: &[u16], file_handle: HANDLE) -> Option<RawSignature> {
    let mut cat_admin: isize = 0;
    // SAFETY: acquires a SHA-256 catalog admin context; released by `CatAdminGuard`.
    let acquired = unsafe {
        CryptCATAdminAcquireContext2(
            &mut cat_admin,
            &DRIVER_ACTION_VERIFY,
            BCRYPT_SHA256_ALGORITHM,
            ptr::null(),
            0,
        )
    };
    if acquired == 0 || cat_admin == 0 {
        return None;
    }
    let _admin_guard = CatAdminGuard(cat_admin);

    let mut hash_len: u32 = 0;
    // SAFETY: queries the required buffer length for the file's catalog hash.
    let ok = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file_handle,
            &mut hash_len,
            ptr::null_mut(),
            0,
        )
    };
    if ok == 0 {
        // SAFETY: reads the thread-local Win32 error code.
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER || hash_len == 0 {
            return None;
        }
    }
    if hash_len == 0 {
        return None;
    }

    let mut hash = vec![0u8; hash_len as usize];
    // SAFETY: `hash` has capacity `hash_len` bytes as requested by the preceding call.
    let hashed = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file_handle,
            &mut hash_len,
            hash.as_mut_ptr(),
            0,
        )
    };
    if hashed == 0 {
        return None;
    }
    hash.truncate(hash_len as usize);

    let member_tag: Vec<u16> = encode_hex_upper_wide(&hash);
    let mut enum_guard = CatInfoGuard::new(cat_admin);
    let mut saw_bad = false;
    let mut saw_unevaluated = false;

    while let Some(cat_info_handle) = enum_guard.next(&hash) {
        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        // SAFETY: `cat_info_handle` is valid for the duration of this iteration.
        let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0) };
        if got_info == 0 {
            saw_unevaluated = true;
            continue;
        }

        let mut wintrust_cat = WINTRUST_CATALOG_INFO {
            cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
            pcwszMemberTag: member_tag.as_ptr(),
            pcwszMemberFilePath: wide_path.as_ptr(),
            hMemberFile: file_handle,
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash.len() as u32,
            pcCatalogContext: ptr::null_mut(),
            hCatAdmin: cat_admin,
        };

        let data = base_wintrust_data(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut wintrust_cat,
            },
        );

        let mut guard = WinTrustGuard::new(data);
        match verify_failure(&mut guard) {
            None => {
                return Some(RawSignature::Valid {
                    signer: extract_signer_name(guard.state_data()),
                });
            }
            Some(TrustFailure::Bad) => saw_bad = true,
            // A catalog without a signature of its own vouches for nothing.
            Some(TrustFailure::Unsigned) => {}
            Some(TrustFailure::Unevaluated) => saw_unevaluated = true,
        }
    }

    // SAFETY: reads the thread-local error code set by the final CryptCATAdminEnumCatalogFromHash.
    let enumeration_completed = unsafe { GetLastError() } == ERROR_NOT_FOUND;
    unverified_catalog_verdict(saw_bad, saw_unevaluated, enumeration_completed)
}

fn encode_hex_upper_wide(bytes: &[u8]) -> Vec<u16> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(bytes.len() * 2 + 1);
    for &b in bytes {
        out.push(u16::from(HEX[(b >> 4) as usize]));
        out.push(u16::from(HEX[(b & 0x0f) as usize]));
    }
    out.push(0);
    out
}

fn extract_signer_name(state_data: HANDLE) -> Option<String> {
    if state_data.is_null() {
        return None;
    }

    // SAFETY: `state_data` is a live WVT state handle obtained from a successful WinVerifyTrust call.
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return None;
    }

    // SAFETY: `prov_data` is non-null and valid while `state_data` has not been closed.
    let prov_signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, 0, 0) };
    if prov_signer.is_null() {
        return None;
    }

    // SAFETY: `prov_signer` is non-null and valid while `state_data` has not been closed.
    let prov_cert = unsafe { WTHelperGetProvCertFromChain(prov_signer, 0) };
    if prov_cert.is_null() {
        return None;
    }

    // SAFETY: `prov_cert` is non-null and owned by the WVT state.
    let cert_ctx = unsafe { (*prov_cert).pCert };
    if cert_ctx.is_null() {
        return None;
    }

    // SAFETY: queries the required UTF-16 length (including NUL) for the signer's display name.
    let required = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            ptr::null_mut(),
            0,
        )
    };
    if required <= 1 {
        return None;
    }

    let mut buf = vec![0u16; required as usize];
    // SAFETY: `buf` has length `required` UTF-16 units as returned by the preceding query.
    let written = unsafe {
        CertGetNameStringW(
            cert_ctx,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            buf.as_mut_ptr(),
            required,
        )
    };
    if written <= 1 {
        return None;
    }

    let name = String::from_utf16_lossy(&buf[..(written as usize - 1)]);
    (!name.is_empty()).then_some(name)
}

/// A file of `len` zeros that takes no room on the disk, for the tests.
#[cfg(test)]
pub(crate) fn sparse(path: &Path, len: u64) {
    /// `FSCTL_SET_SPARSE`.
    const SET_SPARSE: u32 = 0x000900C4;
    let file = File::create(path).expect("create");
    let mut returned = 0;
    // SAFETY: the handle is open; the request takes no buffers.
    let done = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            SET_SPARSE,
            ptr::null(),
            0,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
        )
    };
    assert_ne!(done, 0, "{}", io::Error::last_os_error());
    file.set_len(len).expect("extend");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::open_followed;
    use std::cell::Cell;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    #[test]
    fn the_real_path_comes_from_the_handle_and_not_from_how_it_was_reached() {
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let temp = temp.trim_end_matches('\\');
        let root = format!(r"{temp}\tripwarden-real-path-{}", std::process::id());
        let folder = format!(r"{root}\a long folder of the test");
        std::fs::create_dir_all(&folder).expect("folder");
        let file = format!(r"{folder}\outil-é.exe");
        std::fs::write(&file, b"a harmless file").expect("write");
        // The junction names its target by its short name, where the disk makes them.
        let short = |path: &str| {
            let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
            let mut buffer = [0u16; 1024];
            // SAFETY: `wide` is NUL-terminated and `buffer` is as long as stated.
            let length = unsafe {
                windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(
                    wide.as_ptr(),
                    buffer.as_mut_ptr(),
                    1024,
                )
            };
            String::from_utf16_lossy(&buffer[..length as usize])
        };
        let link = format!(r"{root}\link");
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J", &link])
            .arg(short(&folder).to_ascii_lowercase())
            .output()
            .expect("mklink");
        assert!(made.status.success(), "{made:?}");
        let real = |told: &str| {
            let reached = open_followed(told, false).expect("open");
            real_path_of(&reached, told).map(|real| real.text)
        };
        let through = real(&format!(r"{link}\OUTIL-é.EXE"));
        // Case is folded as for every path, not only for ASCII letters.
        let direct = real(&file.to_uppercase());
        // A disk without a letter has only the name it was reached by.
        let letterless = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\tool.exe";
        let reached = Reached {
            file: File::open(&file).expect("open"),
            path: letterless.to_owned(),
        };
        let volume = real_path_of(&reached, &file).map(|real| real.text);
        // A handle that Windows names no path for: an empty answer would mean "where told".
        let nameless = Reached {
            file: File::open("NUL").expect("open"),
            path: file.clone(),
        };
        let elsewhere = real_path_of(&nameless, r"C:\Users\user\tool.exe").map(|real| real.text);
        std::fs::remove_dir(&link).expect("remove the link");
        std::fs::remove_dir_all(&root).expect("remove the folders");
        assert_eq!(
            through.map(|path| path.to_ascii_lowercase()),
            Some(file.to_ascii_lowercase())
        );
        assert_eq!(direct, None);
        assert_eq!(volume.as_deref(), Some(letterless));
        assert_eq!(elsewhere, Some(file));
    }

    #[test]
    fn reading_one_file_has_a_time_limit() {
        let path = std::env::temp_dir().join(format!("tripwarden-slow-{}", std::process::id()));
        std::fs::write(&path, vec![7; 4 * HASH_BUFFER_SIZE]).expect("write");
        let mut file = File::open(&path).expect("open");
        let hashed = compute_sha256(&mut file, Duration::ZERO, &mut || false);
        std::fs::remove_file(&path).expect("remove");
        assert!(matches!(hashed, Hashed::TooSlow));
    }

    #[test]
    fn nothing_more_is_read_once_the_reading_is_given_up() {
        /// A file without end that counts the parts read of it.
        struct Parts<'a>(&'a Cell<u32>);
        impl Read for Parts<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.set(self.0.get() + 1);
                Ok(buf.len())
            }
        }
        let read = Cell::new(0);
        // As a stop asked while the third part is read.
        let mut asked = || read.get() == 3;
        let hashed = compute_sha256(&mut Parts(&read), Duration::from_secs(600), &mut asked);
        assert!(matches!(hashed, Hashed::GivenUp));
        assert_eq!(read.get(), 3);
    }

    #[test]
    fn a_file_too_large_to_read_is_of_unknown_hash_and_signature() {
        let path = std::env::temp_dir().join(format!("tripwarden-large-{}", std::process::id()));
        sparse(&path, (512 << 20) + 1);
        let facts = file_facts(&path);
        // As a file that grows while it is read.
        let mut file = File::open(&path).expect("open");
        let grown = compute_sha256(&mut file, Duration::from_secs(600), &mut || false);
        drop(file);
        std::fs::remove_file(&path).expect("remove");
        assert!(matches!(grown, Hashed::TooLarge));
        assert_eq!((facts.sha256, facts.signature), (None, None));
        assert_eq!(facts.from_internet, Some(false));
        assert_eq!(facts.unexamined, Some(Unexamined::TooLarge));
    }

    struct Folder(std::path::PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> (Folder, std::path::PathBuf) {
        let name = format!("tripwarden-{name}-{}", std::process::id());
        let folder = Folder(std::env::temp_dir().join(name));
        std::fs::create_dir_all(&folder.0).expect("folder");
        let file = folder.0.join("sample.bin");
        std::fs::write(&file, b"a harmless file of a test").expect("write");
        (folder, file)
    }

    fn why(path: &Path) -> Option<Unexamined> {
        let facts = file_facts(path);
        assert_eq!(facts.signature, None, "{facts:?}");
        facts.unexamined
    }

    #[test]
    fn a_file_another_program_keeps_to_itself_is_held() {
        let (_folder, file) = scratch("kept");
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&file)
            .expect("hold");
        assert_eq!(why(&file), Some(Unexamined::Held));
        drop(holder);
        assert_eq!(file_facts(&file).unexamined, None);

        // Opened by others too, but with its bytes locked: the read is refused.
        let locker = File::open(&file).expect("open");
        locker.lock().expect("lock");
        assert_eq!(why(&file), Some(Unexamined::Held));
    }

    #[test]
    fn a_file_kept_elsewhere_is_unreadable() {
        let (_folder, file) = scratch("elsewhere");
        let marked = std::process::Command::new("attrib")
            .arg("+O")
            .arg(&file)
            .status()
            .expect("attrib");
        assert!(marked.success());
        assert_eq!(why(&file), Some(Unexamined::Unreadable));
    }

    #[test]
    fn a_file_that_may_not_be_read_is_unreadable() {
        let (_folder, file) = scratch("denied");
        let icacls = |arguments: &[&str]| {
            let done = std::process::Command::new("icacls")
                .arg(&file)
                .args(arguments)
                .output()
                .expect("icacls");
            assert!(done.status.success());
        };
        // Everyone, by its identifier: the name depends on the language of Windows.
        icacls(&["/deny", "*S-1-1-0:(RD)"]);
        let reason = why(&file);
        icacls(&["/reset"]);
        assert_eq!(reason, Some(Unexamined::Unreadable));
    }

    #[test]
    fn a_file_that_is_not_there_has_no_reason() {
        let (folder, file) = scratch("gone");
        for missing in [
            folder.0.join("none.exe"),
            folder.0.join("none").join("a.exe"),
            folder.0.join("a|b.exe"),
            folder.0.clone(),
        ] {
            assert_eq!(why(&missing), None, "{}", missing.display());
        }

        // Deleted while another program still has it open: the open is refused as denied.
        let holder = std::fs::OpenOptions::new()
            .access_mode(DELETE)
            .open(&file)
            .expect("open to delete");
        let delete = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the handle is open and the structure has the size passed for this class.
        let marked = unsafe {
            SetFileInformationByHandle(
                holder.as_raw_handle(),
                FileDispositionInfo,
                (&raw const delete).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        assert_ne!(marked, 0, "{}", io::Error::last_os_error());
        assert_eq!(why(&file), None);
    }

    #[test]
    fn a_holder_that_never_answers_does_not_hold_up_the_facts() {
        use crate::winpath::{oplock::Oplock, oplock::held, patience};
        use std::time::Duration;
        const LIMIT: Duration = Duration::from_secs(15);
        let temp = long_path(std::env::temp_dir().to_string_lossy().into_owned());
        let folder = Path::new(&temp).join(format!("tripwarden-held-facts-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let file = folder.join("held.bin");
        std::fs::write(&file, b"a harmless file of a test").expect("write");
        let mut ads = file.clone().into_os_string();
        ads.push(":Zone.Identifier");
        let ads = std::path::PathBuf::from(ads);
        std::fs::write(&ads, b"[ZoneTransfer]\r\nZoneId=3\r\n").expect("write mark");

        let facts = held(Oplock::file(&file), LIMIT, || file_facts(&file));
        assert_eq!((facts.sha256, facts.signature), (None, None));
        assert_eq!(facts.hidden, Some(false));
        assert_eq!(facts.unexamined, Some(Unexamined::Held));

        let facts = held(Oplock::file(&ads), LIMIT, || file_facts(&file));
        assert_eq!(facts.from_internet, None);
        assert!(facts.sha256.is_some(), "the file itself is free");

        let free = held(Oplock::file(&file), LIMIT, || {
            patience::new_file();
            no_writer(&file)
        });
        assert!(!free, "cancelled counts as written to");
        std::fs::remove_dir_all(&folder).expect("remove folder");
    }

    #[test]
    fn short_names_become_long() {
        let folder =
            std::env::temp_dir().join(format!("tripwarden long name {}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("create folder");
        let program = folder.join("a long program name.exe");
        std::fs::write(&program, b"x").expect("write program");
        let short = short_path(&program);
        let long = short.clone().map(long_path);
        std::fs::remove_dir_all(&folder).expect("remove folder");
        if let (Some(short), Some(long)) = (short, long) {
            assert_ne!(short, long);
            assert!(!long.contains('~'), "{long}");
            assert!(long.ends_with("\\a long program name.exe"), "{long}");
        }
    }

    #[test]
    fn paths_without_an_existing_short_name_are_unchanged() {
        for path in [
            r"C:\Windows\explorer.exe",
            r"C:\missing~1\a.exe",
            r"\\server\share~1\a.exe",
            "",
        ] {
            assert_eq!(long_path(path.to_owned()), path);
        }
    }
    use windows_sys::Win32::Foundation::{CRYPT_E_FILE_ERROR, TRUST_E_SYSTEM_ERROR};

    #[test]
    fn only_explicit_results_are_unsigned_or_bad() {
        use TrustFailure::{Bad, Unevaluated, Unsigned};
        let cases = [
            (TRUST_E_NOSIGNATURE, TRUST_E_NOSIGNATURE, Unsigned),
            (TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, Unsigned),
            (TRUST_E_NOSIGNATURE, CRYPT_E_FILE_ERROR, Unevaluated),
            (TRUST_E_NOSIGNATURE, 0, Unevaluated),
            (TRUST_E_SUBJECT_FORM_UNKNOWN, 0, Unsigned),
            (TRUST_E_BAD_DIGEST, 0, Bad),
            (CERT_E_UNTRUSTEDROOT, 0, Bad),
            (TRUST_E_EXPLICIT_DISTRUST, 0, Bad),
            (CRYPT_E_FILE_ERROR, 0, Unevaluated),
            (TRUST_E_SYSTEM_ERROR, 0, Unevaluated),
            // HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION)
            (0x8007_0020_u32 as i32, 0, Unevaluated),
        ];
        for (status, last_error, expected) in cases {
            assert_eq!(
                classify_trust_failure(status, last_error),
                expected,
                "status {status:#010x}, last error {last_error:#010x}"
            );
        }
    }

    #[test]
    fn catalog_verdict_tells_invalid_from_absent_and_unknown() {
        use RawSignature::{Absent, Invalid};
        assert_eq!(unverified_catalog_verdict(false, true, true), None);
        assert_eq!(unverified_catalog_verdict(true, true, true), None);
        assert_eq!(unverified_catalog_verdict(true, false, true), Some(Invalid));
        assert_eq!(unverified_catalog_verdict(false, false, true), Some(Absent));
        assert_eq!(unverified_catalog_verdict(false, false, false), None);
    }

    #[test]
    fn the_journal_number_of_a_file_grows_when_it_is_written() {
        let path = std::env::temp_dir().join(format!("tripwarden-usn-{}", std::process::id()));
        std::fs::write(&path, b"one").expect("write file");
        let first = file_stamp(&path).and_then(|stamp| stamp.usn);
        std::fs::write(&path, b"two").expect("rewrite file");
        let second = file_stamp(&path).and_then(|stamp| stamp.usn);
        let _ = std::fs::remove_file(&path);
        assert!(first.is_some() && second > first, "{first:?} {second:?}");
    }

    #[test]
    fn maps_raw_signature_to_core_signature() {
        let valid = |signer: &str| {
            Some(RawSignature::Valid {
                signer: Some(signer.into()),
            })
        };
        assert_eq!(map_signature(None), None);
        assert_eq!(
            map_signature(Some(RawSignature::Absent)),
            Some(Signature::Unsigned)
        );
        assert_eq!(
            map_signature(Some(RawSignature::Invalid)),
            Some(Signature::Invalid)
        );
        for signer in ["Microsoft Windows", "Microsoft Corporation"] {
            assert_eq!(map_signature(valid(signer)), Some(Signature::Microsoft));
        }
        assert_eq!(
            map_signature(valid("Example Software Ltd")),
            Some(Signature::Trusted {
                signer: "Example Software Ltd".into()
            })
        );
        assert_eq!(
            map_signature(Some(RawSignature::Valid { signer: None })),
            None
        );
    }
}
