//! Moving a file into the quarantine folder and back.
//!
//! The container of one file is `<item>.twq`; while it is written it is `<item>.part`. The
//! original is deleted only after the container has its name, was flushed and was read back, and
//! through the same handle that was verified, so at every moment the file exists at least once.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use tripwarden_actions::Failure;
use tripwarden_core::{Sha256, Signature, Timestamp, WinPath};
use tripwarden_protocol::QuarantinedItem;
use tripwarden_quarantine::{
    MAX_FILE_BYTES, MAX_STREAMS, MAX_STREAMS_BYTES, Metadata, OpenError, SealError, Stream, open,
    read_metadata, seal,
};
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_DISK_FULL, ERROR_FILE_CORRUPT, ERROR_FILE_EXISTS, GENERIC_ALL,
    GENERIC_READ, GENERIC_WRITE, GetLastError, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, INHERIT_ONLY_ACE,
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::relative::{self, Folders, Missing, Open};
use super::{Hook, Places, Stage, failure, file, win32};
use crate::file_facts::signature_of;
use crate::winpath::{canonical, is_local, is_online_only, literal};

/// Only the system and administrators, for the folder and all that is put in it; nothing is
/// inherited from above.
const FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const CONTAINER: &str = "twq";
const PARTIAL: &str = "part";

/// What `prepare` reads for a file: the name of its container.
pub(super) fn prepare(path: &WinPath, sha256: Sha256) -> Result<super::Undo, Failure> {
    let path = accepted(path)?;
    Ok(super::Undo::Quarantine {
        item: u64::from_le_bytes(random()?),
        path,
        sha256,
    })
}

/// A path that names one file on a disk of this PC and nothing else.
pub(super) fn accepted(path: &WinPath) -> Result<String, Failure> {
    let text = &path.text;
    if path.lossy
        || text.contains(char::REPLACEMENT_CHARACTER)
        || !file::is_drive_path(text)
        || canonical(text) != *text
        || !is_local(text)
    {
        return Err(Failure::Refused);
    }
    Ok(text.clone())
}

fn random<const N: usize>() -> Result<[u8; N], Failure> {
    let mut bytes = [0; N];
    // SAFETY: `bytes` holds `N` bytes; no algorithm handle is needed with this flag.
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != 0 {
        return Err(Failure::Other(status));
    }
    Ok(bytes)
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// The quarantine folder, checked, and held with those above it so that none can be renamed or
/// replaced.
struct Folder {
    path: PathBuf,
    _above: Folders,
    held: File,
}

impl Folder {
    fn file(&self, item: u64, extension: &str) -> PathBuf {
        self.path.join(format!("{item:016x}.{extension}"))
    }
}

/// A security descriptor made from text, freed when dropped.
struct Descriptor(*mut std::ffi::c_void);

impl Descriptor {
    fn new(sddl: &str) -> Result<Self, Failure> {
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
            // SAFETY: the error of the call above.
            return Err(win32(unsafe { GetLastError() }));
        }
        Ok(Self(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// Opens the quarantine folder, making it and the folder it is in first when `create`; `None`
/// when it is not there.
///
/// Both must belong to the system or to administrators: in the folder nothing is granted to
/// others, and in the one above they can neither delete nor rename. A folder that another made
/// is refused, not taken over: that is for the installation.
fn folder(places: &Places, create: bool) -> Result<Option<Folder>, Failure> {
    let text = places.quarantine.to_string_lossy();
    if !file::is_drive_path(&text) || !is_local(&text) {
        return Err(Failure::Refused);
    }
    let text = canonical(&text);
    let descriptor = Descriptor::new(FOLDER_SDDL)?;
    let (parent, name) = text.rsplit_once('\\').ok_or(Failure::Refused)?;
    // Not directly in the root of a drive, which this program does not own.
    if parent.len() <= 2 {
        return Err(Failure::Refused);
    }
    let missing = match create {
        true => Missing::MakeLast(descriptor.0.cast()),
        false => Missing::Fail,
    };
    let above = match relative::folders(parent, missing) {
        Ok(above) => above,
        Err(Failure::AlreadyGone) if !create => return Ok(None),
        Err(failure) => return Err(failure),
    };
    // Without the right asked for only to make it, the owner is read on a handle of its own.
    let reading = OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(literal(parent))
        .map_err(|error| failure(&error))?;
    if !trusted_folder(
        &reading,
        FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL,
    )? {
        return Err(Failure::Refused);
    }
    let how = Open {
        access: FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE,
        disposition: FILE_OPEN,
        options: 0,
    };
    let held = match relative::open_in(above.last(), name, &how) {
        Ok(held) => held,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if !create {
                return Ok(None);
            }
            relative::create_folder_in(above.last(), name, &how, descriptor.0.cast())
                .or_else(|error| relative::open_in(above.last(), name, &how).map_err(|_| error))
                .map_err(|error| failure(&error))?
        }
        Err(error) => return Err(failure(&error)),
    };
    let attributes = file::information(&held)?.dwFileAttributes;
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !trusted_folder(&held, u32::MAX)?
    {
        return Err(Failure::Refused);
    }
    Ok(Some(Folder {
        path: literal(&text),
        _above: above,
        held,
    }))
}

/// Whether the folder belongs to the system or to administrators and grants to others none of
/// the rights in `forbidden`.
fn trusted_folder(folder: &File, forbidden: u32) -> Result<bool, Failure> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the handle has `READ_CONTROL`; `owner` and `dacl` point into `descriptor`, freed
    // once below.
    let status = unsafe {
        GetSecurityInfo(
            folder.as_raw_handle(),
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
        return Err(win32(status));
    }
    let trusted = |sid: PSID| {
        // SAFETY: `sid` points to an identifier inside the descriptor.
        unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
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

/// A file that fails after a number of bytes, as a full disk does; outside tests there is no
/// such number.
struct Limited<'a> {
    file: &'a File,
    room: u64,
}

impl Write for Limited<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(io::Error::from_raw_os_error(ERROR_DISK_FULL as i32));
        }
        let most = usize::try_from(self.room).map_or(buffer.len(), |room| room.min(buffer.len()));
        let written = self.file.write(&buffer[..most])?;
        self.room -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The alternate streams of the open file, and the handles that keep others from writing them.
fn read_streams(file: &File) -> Result<(Vec<Stream>, Vec<File>), Failure> {
    let names = file::streams(file)?;
    // More than a container holds.
    if names.len() > MAX_STREAMS {
        return Err(Failure::Refused);
    }
    let mut left = MAX_STREAMS_BYTES as u64;
    let mut streams = Vec::new();
    let mut held = Vec::new();
    for name in names {
        let how = Open {
            access: GENERIC_READ,
            share: FILE_SHARE_READ | FILE_SHARE_DELETE,
            disposition: FILE_OPEN,
            options: 0,
        };
        let mut stream = relative::open_in(file, &format!(":{name}:$DATA"), &how)
            .map_err(|error| failure(&error))?;
        let mut content = Vec::new();
        io::Read::read_to_end(&mut io::Read::take(&mut stream, left + 1), &mut content)
            .map_err(|error| failure(&error))?;
        left = left
            .checked_sub(content.len() as u64)
            .ok_or(Failure::Refused)?;
        streams.push(Stream { name, content });
        held.push(stream);
    }
    Ok((streams, held))
}

/// One file to move into quarantine.
pub(super) struct Request<'a> {
    pub item: u64,
    pub path: &'a str,
    pub sha256: Sha256,
    pub finding: u64,
    /// A file of a startup folder: it must be where the entry says, and an unknown signature,
    /// which is what a shortcut has, does not keep it there.
    pub startup: bool,
}

/// Moves a file into quarantine. On any error the file stays as it was and no container is
/// left. A file with other names (hard links) is refused: deleting one name would leave the
/// program runnable by another, and the report could not say so.
pub(super) fn quarantine(places: &Places, hook: &Hook, request: &Request) -> Result<(), Failure> {
    let path = accepted(&WinPath::new(request.path))?;
    let folder = folder(places, true)?.ok_or(Failure::Refused)?;
    let (above, name) = relative::parent_of(&path, Missing::Fail)?;
    let how = Open {
        access: GENERIC_READ | DELETE,
        share: FILE_SHARE_READ,
        disposition: FILE_OPEN,
        options: 0,
    };
    // Someone writing it makes this fail with a sharing violation.
    let mut original =
        relative::open_in(above.last(), name, &how).map_err(|error| failure(&error))?;
    let information = file::information(&original)?;
    let attributes = information.dwFileAttributes;
    // A folder or a link stands where the file was.
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 || relative::redirects(&original)? {
        return Err(Failure::Changed);
    }
    // Reading a file kept online would download it.
    if is_online_only(attributes) || information.nNumberOfLinks != 1 {
        return Err(Failure::Refused);
    }
    // Where it really is, whatever links its folders are.
    let real = file::final_path(&original)?;
    let within = |other: &Path| WinPath::new(real.as_str()).starts_with_folder(&resolved(other));
    if !is_local(&real) || within(&places.windows) || within(&folder.path_without_prefix()) {
        return Err(Failure::Refused);
    }
    // Short names and volumes mounted in a folder lead elsewhere too.
    if WinPath::new(real.as_str()) != WinPath::new(path.as_str()) {
        return Err(Failure::Changed);
    }
    // Before the content is read, which may move the time of the last access.
    let basic = file::basic(&original)?;
    let (sha256, size) = file::digest(&mut original)?;
    if sha256 != request.sha256 {
        return Err(Failure::Changed);
    }
    match signature_of(&literal(&real), &mut original) {
        Some(Signature::Microsoft) => return Err(Failure::Refused),
        None if !request.startup => return Err(Failure::Refused),
        _ => {}
    }
    let security = file::security(&original)?;
    let (streams, held) = read_streams(&original)?;
    let metadata = Metadata {
        path: WinPath::new(real.as_str()),
        sha256,
        size,
        created: basic.CreationTime as u64,
        modified: basic.LastWriteTime as u64,
        accessed: basic.LastAccessTime as u64,
        attributes,
        security,
        finding: request.finding,
        quarantined_at: now(),
    };

    let partial = folder.file(request.item, PARTIAL);
    let container = folder.file(request.item, CONTAINER);
    let written = write_container(&partial, &mut original, &metadata, &streams, hook)
        .and_then(|()| {
            hook.reach(Stage::Verified)?;
            move_new(&partial, &container)
        })
        .and_then(|()| hook.reach(Stage::Sealed))
        .and_then(|()| {
            // A name may have been added meanwhile.
            if file::information(&original)?.nNumberOfLinks != 1 {
                return Err(Failure::Refused);
            }
            // Refused for a program that is running: its processes are ended first.
            file::delete(&original).map_err(|error| match failure(&error) {
                Failure::NotAllowed => Failure::Refused,
                other => other,
            })
        });
    if let Err(failure) = written {
        // The original is whole and in its place: nothing of the attempt is kept.
        let _ = fs::remove_file(&partial);
        let _ = fs::remove_file(&container);
        return Err(failure);
    }
    drop(held);
    drop(original);
    hook.reach(Stage::Deleted)
}

impl Folder {
    fn path_without_prefix(&self) -> PathBuf {
        let text = self.path.to_string_lossy();
        text.strip_prefix(r"\\?\").unwrap_or(&text).into()
    }
}

/// The real path of a folder, or the one given when it cannot be opened.
fn resolved(folder: &Path) -> String {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(folder)
        .ok()
        .and_then(|held| file::final_path(&held).ok())
        .unwrap_or_else(|| folder.to_string_lossy().into_owned())
}

fn now() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    Timestamp(since.map_or(0, |since| {
        i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
    }))
}

/// Writes the container, flushes it and reads it back.
fn write_container(
    partial: &Path,
    original: &mut File,
    metadata: &Metadata,
    streams: &[Stream],
    hook: &Hook,
) -> Result<(), Failure> {
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(partial)
        .map_err(|error| failure(&error))?;
    original
        .seek(SeekFrom::Start(0))
        .map_err(|error| failure(&error))?;
    let sink = Limited {
        file: &output,
        room: hook.room(Stage::Writing),
    };
    seal(&mut *original, metadata, streams, random()?, sink).map_err(|error| match error {
        // More than a container holds, such as very large alternate streams.
        SealError::Invalid(_) => Failure::Refused,
        SealError::Changed => Failure::Changed,
        SealError::Source(error) | SealError::Destination(error) => failure(&error),
    })?;
    hook.reach(Stage::Writing)?;
    output.sync_all().map_err(|error| failure(&error))?;
    drop(output);

    let written = File::open(partial).map_err(|error| failure(&error))?;
    let back = open(written, io::sink()).map_err(|error| damaged(&error))?;
    if back.metadata != *metadata || back.streams != streams {
        return Err(Failure::Other(ERROR_FILE_CORRUPT as i32));
    }
    Ok(())
}

fn damaged(error: &OpenError) -> Failure {
    match error {
        OpenError::Container(error) | OpenError::Destination(error) => failure(error),
        _ => Failure::Other(ERROR_FILE_CORRUPT as i32),
    }
}

/// Renames `from` to `to`, which must not exist, and returns when the disk knows it.
fn move_new(from: &Path, to: &Path) -> Result<(), Failure> {
    let (from, to) = (wide(from), wide(to));
    // SAFETY: two NUL-terminated paths.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
        // SAFETY: the error of the call above.
        return Err(win32(unsafe { GetLastError() }));
    }
    Ok(())
}

/// Puts the file of `item` back where it was, never over another file.
///
/// `expected` is the path and content asked for when an action is undone, which may never have
/// happened: then the file is still in its place and there is nothing to do but to remove what
/// was left of the attempt.
pub(super) fn restore(
    places: &Places,
    hook: &Hook,
    item: u64,
    expected: Option<(&str, Sha256)>,
) -> Result<(), Failure> {
    let folder = folder(places, false)?;
    let container = folder
        .as_ref()
        .map(|folder| (folder, folder.file(item, CONTAINER)));
    if let Some(folder) = &folder {
        relative::remove_leftover(&folder.held, &format!("{item:016x}.{PARTIAL}"))?;
    }
    let present = |path: &Path| match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failure(&error)),
    };
    let container = match &container {
        Some((_, path)) if present(path)? => path,
        // No container: the file never left, or was already restored.
        _ => {
            let (path, sha256) = expected.ok_or(Failure::AlreadyGone)?;
            let path = accepted(&WinPath::new(path))?;
            let (above, name) = relative::parent_of(&path, Missing::Fail)?;
            return match holds(above.last(), name, sha256, None)? {
                Some(true) => Ok(()),
                Some(false) => Err(Failure::Changed),
                None => Err(Failure::AlreadyGone),
            };
        }
    };
    let listing = File::open(container)
        .map_err(|error| failure(&error))
        .and_then(|file| read_metadata(file).map_err(|error| damaged(&error)))?;
    let metadata = listing.metadata;
    let path = metadata.path.text.as_str();
    if !file::is_drive_path(path) || canonical(path) != path || !is_local(path) {
        return Err(Failure::Refused);
    }
    if metadata.path.starts_with_folder(&resolved(&places.windows)) {
        return Err(Failure::Refused);
    }
    // The path was the real one when the file left it, so a link there now was put afterwards
    // and may lead into Windows or to the network. Folders that are gone are made again.
    let (above, name) = relative::parent_of(path, Missing::Make)?;
    let folder_of_file = above.last();
    let real = file::final_path(folder_of_file)?;
    let parent = &path[..path.len() - name.len()];
    if WinPath::new(real.trim_end_matches('\\')) != WinPath::new(parent.trim_end_matches('\\')) {
        return Err(Failure::Changed);
    }
    hook.reach(Stage::Walked)?;
    // Made a junction while still empty, the folder takes nothing: that is what has changed.
    let changed = |failure| match relative::redirects(folder_of_file) {
        Ok(true) => Failure::Changed,
        _ => failure,
    };
    let temporary = format!(".tripwarden-{item:016x}.tmp");
    relative::remove_leftover(folder_of_file, &temporary).map_err(changed)?;

    match holds(folder_of_file, name, metadata.sha256, Some(metadata.size)).map_err(changed)? {
        // Asked from the view, the file there may lack the streams and permissions of the one
        // in quarantine: that one is kept.
        Some(true) if expected.is_none() => return Err(Failure::Changed),
        Some(true) => {}
        Some(false) => return Err(Failure::Changed),
        None => {
            let how = Open {
                access: GENERIC_READ | GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER,
                // Nobody else can write it, move it or delete it.
                share: FILE_SHARE_READ,
                disposition: FILE_CREATE,
                options: FILE_NON_DIRECTORY_FILE,
            };
            let mut output = relative::open_in(folder_of_file, &temporary, &how)
                .map_err(|error| changed(failure(&error)))?;
            let written = write_back(container, &mut output, folder_of_file, hook).and_then(|()| {
                hook.reach(Stage::Prepared)?;
                relative::rename_into(&output, folder_of_file, name).map_err(
                    |error| match error.raw_os_error().map(|code| code as u32) {
                        Some(ERROR_ALREADY_EXISTS | ERROR_FILE_EXISTS) => Failure::Changed,
                        _ => failure(&error),
                    },
                )?;
                hook.reach(Stage::Flushing)?;
                // The container goes only when the disk knows the file under its name.
                file::flush(&output).map_err(|error| failure(&error))
            });
            if let Err(failure) = written {
                // After the rename the file is whole in its place and stays there.
                if file::final_path(&output).is_ok_and(|real| real.ends_with(&temporary)) {
                    let _ = file::delete(&output);
                }
                return Err(failure);
            }
        }
    }
    hook.reach(Stage::Restored)?;
    fs::remove_file(container).map_err(|error| failure(&error))?;
    drop(folder);
    Ok(())
}

/// Whether the file `name` of `folder` has this content, and size when it is known; `None` when
/// nothing is there.
fn holds(
    folder: &File,
    name: &str,
    sha256: Sha256,
    size: Option<u64>,
) -> Result<Option<bool>, Failure> {
    let how = Open {
        access: GENERIC_READ,
        share: FILE_SHARE_READ | FILE_SHARE_DELETE,
        disposition: FILE_OPEN,
        options: 0,
    };
    let mut file = match relative::open_in(folder, name, &how) {
        Ok(file) => file,
        Err(error) => {
            return match failure(&error) {
                Failure::AlreadyGone => Ok(None),
                other => Err(other),
            };
        }
    };
    let attributes = file::information(&file)?.dwFileAttributes;
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 || relative::redirects(&file)? {
        return Ok(Some(false));
    }
    // A file of another size is told apart without reading it.
    let length = file::size(&file)?;
    if size.is_some_and(|size| size != length) || length > MAX_FILE_BYTES {
        return Ok(Some(false));
    }
    Ok(Some(file::digest(&mut file)?.0 == sha256))
}

/// Writes the content of `container` to `output`, a new file of `folder`, and gives it its
/// streams, security, times and attributes.
fn write_back(
    container: &Path,
    output: &mut File,
    folder: &File,
    hook: &Hook,
) -> Result<(), Failure> {
    // With the file in it, the folder can no longer be made a junction: it was not before.
    if relative::redirects(folder)? {
        return Err(Failure::Changed);
    }
    let sink = Limited {
        file: output,
        room: hook.room(Stage::Restoring),
    };
    let container = File::open(container).map_err(|error| failure(&error))?;
    let opened = open(container, sink).map_err(|error| damaged(&error))?;
    hook.reach(Stage::Restoring)?;
    for stream in &opened.streams {
        let how = Open {
            access: GENERIC_WRITE,
            // The file is open with the right to delete it, which its streams must share.
            share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition: FILE_CREATE,
            options: 0,
        };
        relative::open_in(output, &format!(":{}:$DATA", stream.name), &how)
            .and_then(|mut file| {
                file.write_all(&stream.content)?;
                file.sync_all()
            })
            .map_err(|error| failure(&error))?;
    }
    if file::digest(output)?.0 != opened.metadata.sha256 {
        return Err(Failure::Other(ERROR_FILE_CORRUPT as i32));
    }
    output.sync_all().map_err(|error| failure(&error))?;
    let metadata = opened.metadata;
    file::set_security(output, &metadata.security)?;
    // Last: writing the streams moves the times.
    file::set_basic(
        output,
        metadata.created,
        metadata.modified,
        metadata.accessed,
        metadata.attributes,
    )
}

/// The quarantined files, oldest first.
pub(super) fn list(places: &Places) -> Result<Vec<QuarantinedItem>, Failure> {
    let Some(folder) = folder(places, false)? else {
        return Ok(Vec::new());
    };
    let mut items = Vec::new();
    for entry in fs::read_dir(&folder.path).map_err(|error| failure(&error))? {
        let path = entry.map_err(|error| failure(&error))?.path();
        let item = path
            .extension()
            .filter(|extension| *extension == CONTAINER)
            .and_then(|_| path.file_stem()?.to_str())
            .and_then(|stem| u64::from_str_radix(stem, 16).ok());
        let listing = item.and_then(|_| read_metadata(File::open(&path).ok()?).ok());
        let (Some(item), Some(listing)) = (item, listing) else {
            continue;
        };
        let metadata = listing.metadata;
        items.push(QuarantinedItem {
            item,
            at: metadata.quarantined_at,
            finding: metadata.finding,
            path: metadata.path,
            sha256: metadata.sha256,
            size: metadata.size,
        });
    }
    items.sort_by_key(|item| (item.at, item.item));
    Ok(items)
}

pub(super) fn delete(places: &Places, item: u64) -> Result<(), Failure> {
    let folder = folder(places, false)?.ok_or(Failure::AlreadyGone)?;
    fs::remove_file(folder.file(item, CONTAINER)).map_err(|error| failure(&error))
}
