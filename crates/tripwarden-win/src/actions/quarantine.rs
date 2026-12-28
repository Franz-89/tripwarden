//! Moving a file into the quarantine folder and back.
//!
//! The container of one file is `<item>.twq`; while it is written it is `<item>.part`. The
//! original is deleted only after the container has its name, was flushed and was read back, and
//! through the same handle that was verified, so at every moment the file exists at least once.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use tripwarden_actions::Failure;
use tripwarden_core::{Sha256, Signature, Timestamp, WinPath};
use tripwarden_quarantine::{
    MAX_FILE_BYTES, MAX_STREAMS, MAX_STREAMS_BYTES, Metadata, OpenError, SealError, Stream, open,
    read_metadata, seal,
};
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_DISK_FULL, ERROR_FILE_CORRUPT, ERROR_FILE_EXISTS, GENERIC_ALL,
    GENERIC_READ, GENERIC_WRITE, GetLastError,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::relative::{self, Folders, Missing, Open};
use super::{Hook, Places, Stage, failure, file, win32};
use crate::access::{self, Descriptor};
use crate::file_facts::signature_of;
use crate::winpath::patience::{PATIENCE, bounded, within};
use crate::winpath::{canonical, is_local, is_online_only, literal};

/// Only the system and administrators, for the folder and all that is put in it; nothing is
/// inherited from above.
const FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const CONTAINER: &str = "twq";
const PARTIAL: &str = "part";

/// What `prepare` reads for a file: the name of its container.
pub(super) fn prepare(path: &WinPath, sha256: Sha256) -> Result<super::Undo, Failure> {
    let path = accepted(path)?;
    // Said now: at the move, a link among the folders would pass for a change.
    if let Err(error) = relative::open_unredirected(&path, false)
        && error.kind() == io::ErrorKind::Unsupported
    {
        return Err(Failure::Redirected);
    }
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
        self.path.join(name_of(item, extension))
    }
}

fn name_of(item: u64, extension: &str) -> String {
    format!("{item:016x}.{extension}")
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
    let descriptor = Descriptor::new(FOLDER_SDDL).map_err(|error| failure(&error))?;
    let (parent, name) = text.rsplit_once('\\').ok_or(Failure::Refused)?;
    // Not directly in the root of a drive, which this program does not own.
    if parent.len() <= 2 {
        return Err(Failure::Refused);
    }
    let missing = match create {
        true => Missing::MakeLast(descriptor.as_ptr().cast()),
        false => Missing::Fail,
    };
    let above = match relative::folders(parent, missing) {
        Ok(above) => above,
        Err(Failure::AlreadyGone) if !create => return Ok(None),
        Err(failure) => return Err(failure),
    };
    // Without the right asked for only to make it, the owner is read on a handle of its own.
    let reading = bounded(|| {
        OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(literal(parent))
    })
    .map_err(|error| failure(&error))?;
    let forbidden = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    if !access::trusted(&reading, forbidden).map_err(|error| failure(&error))? {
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
            relative::create_folder_in(above.last(), name, &how, descriptor.as_ptr().cast())
                .or_else(|error| relative::open_in(above.last(), name, &how).map_err(|_| error))
                .map_err(|error| failure(&error))?
        }
        Err(error) => return Err(failure(&error)),
    };
    let attributes = file::information(&held)?.dwFileAttributes;
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !access::trusted(&held, u32::MAX).map_err(|error| failure(&error))?
    {
        return Err(Failure::Refused);
    }
    Ok(Some(Folder {
        path: literal(&text),
        _above: above,
        held,
    }))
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
        // At most 1 MiB in all, so one limit covers it.
        within(PATIENCE, || {
            io::Read::read_to_end(&mut io::Read::take(&mut stream, left + 1), &mut content)
        })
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
/// `path` and `sha256` are what was asked to be quarantined, which may never have happened: then
/// the file is still in its place and there is nothing to do but to remove what was left of the
/// attempt. A file already in its place stands for the kept one, whose container goes, only when
/// it has its content, alternate streams and permissions.
pub(super) fn restore(
    places: &Places,
    hook: &Hook,
    item: u64,
    path: &str,
    sha256: Sha256,
) -> Result<(), Failure> {
    let folder = folder(places, false)?;
    let mut container = None;
    if let Some(folder) = &folder {
        relative::remove_leftover(&folder.held, &name_of(item, PARTIAL))?;
        if kept(folder, &name_of(item, CONTAINER), 0)?.is_some() {
            container = Some(folder.file(item, CONTAINER));
        }
    }
    // No container: the file never left, or was already restored.
    let Some(container) = &container else {
        let path = accepted(&WinPath::new(path))?;
        let (above, name) = relative::parent_of(&path, Missing::Fail)?;
        return match holds(above.last(), name, sha256, None)? {
            Some((true, _)) => Ok(()),
            Some((false, _)) => Err(Failure::Changed),
            None => Err(Failure::AlreadyGone),
        };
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
        // With the same content only, it may be a copy that lacks what the kept one has.
        // Both comparisons are of the one file that was opened: the owner of the folder can put
        // another under its name at any time.
        Some((true, file)) => {
            hook.reach(Stage::Compared)?;
            if !as_kept(&file, container)? {
                return Err(Failure::Changed);
            }
        }
        Some(_) => return Err(Failure::Changed),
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

/// Whether the file `name` of `folder` has this content, and size when it is known, with the
/// handle it was read through; `None` when nothing is there.
fn holds(
    folder: &File,
    name: &str,
    sha256: Sha256,
    size: Option<u64>,
) -> Result<Option<(bool, File)>, Failure> {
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
        return Ok(Some((false, file)));
    }
    // A file of another size is told apart without reading it.
    let length = file::size(&file)?;
    if size.is_some_and(|size| size != length) || length > MAX_FILE_BYTES {
        return Ok(Some((false, file)));
    }
    let same = file::digest(&mut file)?.0 == sha256;
    Ok(Some((same, file)))
}

/// Whether the open `file` has the alternate streams and the permissions that `container` keeps.
fn as_kept(file: &File, container: &Path) -> Result<bool, Failure> {
    let container = File::open(container).map_err(|error| failure(&error))?;
    let mut kept = open(container, io::sink()).map_err(|error| damaged(&error))?;
    let (mut streams, _held) = read_streams(file)?;
    streams.sort_by(|one, other| one.name.cmp(&other.name));
    kept.streams.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(streams == kept.streams && file::security(file)? == kept.metadata.security)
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

/// The file `name` of the quarantine folder, opened itself and never what a link of that name
/// leads to; `None` when there is nothing. A link or a folder there was not put by this program:
/// it is `Changed`, and left as it is.
fn kept(folder: &Folder, name: &str, access: u32) -> Result<Option<File>, Failure> {
    let how = Open {
        access: access | FILE_READ_ATTRIBUTES,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        disposition: FILE_OPEN,
        options: 0,
    };
    let found = match relative::open_in(&folder.held, name, &how) {
        Ok(found) => found,
        Err(error) => {
            return match failure(&error) {
                Failure::AlreadyGone => Ok(None),
                other => Err(other),
            };
        }
    };
    if file::information(&found)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
        || relative::redirects(&found)?
    {
        return Err(Failure::Changed);
    }
    Ok(Some(found))
}

/// The size of the container of `item`, which is not read: a damaged one is kept too.
pub(super) fn held_size(places: &Places, item: u64) -> Result<u64, Failure> {
    let folder = folder(places, false)?.ok_or(Failure::AlreadyGone)?;
    let container = kept(&folder, &name_of(item, CONTAINER), 0)?;
    file::size(&container.ok_or(Failure::AlreadyGone)?)
}

/// Deletes for good the container of `item`, and what an interrupted quarantine left of it.
/// `AlreadyGone` when there is no container. The file the container was made from is not touched.
pub(super) fn discard(places: &Places, item: u64) -> Result<(), Failure> {
    let folder = folder(places, false)?.ok_or(Failure::AlreadyGone)?;
    match kept(&folder, &name_of(item, PARTIAL), DELETE) {
        Ok(Some(partial)) => file::delete(&partial).map_err(|error| failure(&error))?,
        // Something else in its place does not keep the container from going.
        Ok(None) | Err(Failure::Changed) => {}
        Err(failure) => return Err(failure),
    }
    let container = kept(&folder, &name_of(item, CONTAINER), DELETE)?;
    file::delete(&container.ok_or(Failure::AlreadyGone)?).map_err(|error| failure(&error))
}
