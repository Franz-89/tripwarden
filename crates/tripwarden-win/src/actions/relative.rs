//! Opening, creating and renaming by name inside a folder that is held open.
//!
//! A full path is read again at every use, and whoever controls one of its folders can make it
//! lead elsewhere meanwhile. Here each folder down to a file is held, shared so that nobody can
//! rename or delete it, and the next is opened inside it, never through a junction or a symbolic
//! link. A held folder can still be made a junction while it is empty: whoever makes something
//! in one checks [`redirects`] afterwards, when it can no longer be.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr;

use tripwarden_actions::Failure;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
    FileRenameInformation, NTCREATEFILE_CREATE_DISPOSITION, NTCREATEFILE_CREATE_OPTIONS,
    NtCreateFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_DELETE_PENDING, ERROR_INVALID_NAME, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE,
    RtlNtStatusToDosError, STATUS_DELETE_PENDING, UNICODE_STRING,
};
use windows_sys::Win32::Security::SECURITY_DESCRIPTOR;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, FileAttributeTagInfo, GetDriveTypeW, GetFileInformationByHandleEx,
    GetVolumePathNamesForVolumeNameW, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use super::{failure, file, win32};
use crate::winpath::patience::{self, bounded};
use crate::winpath::{canonical, is_local, is_no_root, root_length};

/// The bit of a reparse tag that says its point stands for another path.
const NAME_SURROGATE: u32 = 0x2000_0000;

fn status_error(status: NTSTATUS) -> io::Error {
    // Windows calls it denied, as a file that may not be read.
    if status == STATUS_DELETE_PENDING {
        return io::Error::from_raw_os_error(ERROR_DELETE_PENDING as i32);
    }
    // SAFETY: translates a status into a Win32 code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    io::Error::from_raw_os_error(code as i32)
}

/// One name, or `:stream` of the file that is given as the folder.
fn units(name: &str) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let plain = !matches!(name, "" | "." | "..") && !name.contains(['\\', '/', '\0']);
    let colon = name.find(':');
    if !plain || colon.is_some_and(|at| at != 0) || units.len() >= 32_000 {
        return Err(io::Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    Ok(units)
}

/// What to open and how.
pub(crate) struct Open {
    pub access: u32,
    pub share: FILE_SHARE_MODE,
    pub disposition: NTCREATEFILE_CREATE_DISPOSITION,
    pub options: NTCREATEFILE_CREATE_OPTIONS,
}

/// Opens or creates `name` inside the open `folder`. A link of that name is opened itself.
pub(crate) fn open_in(folder: &File, name: &str, how: &Open) -> io::Result<File> {
    open_with(folder, name, how, ptr::null())
}

/// Creates the folder `name` inside `folder` with the security descriptor, and opens it.
pub(super) fn create_folder_in(
    folder: &File,
    name: &str,
    how: &Open,
    descriptor: *const SECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let how = Open {
        access: how.access,
        share: how.share,
        disposition: FILE_CREATE,
        options: FILE_DIRECTORY_FILE,
    };
    open_with(folder, name, &how, descriptor)
}

fn open_with(
    folder: &File,
    name: &str,
    how: &Open,
    descriptor: *const SECURITY_DESCRIPTOR,
) -> io::Result<File> {
    let mut units = units(name)?;
    let length = (units.len() * 2) as u16;
    let object = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: folder.as_raw_handle(),
        ObjectName: &object,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor,
        SecurityQualityOfService: ptr::null(),
    };
    // An open that breaks a lock waits for its holder, without end.
    bounded(|| {
        let mut handle: HANDLE = ptr::null_mut();
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: every pointer refers to a value that outlives the call; `descriptor` is null
        // or a valid descriptor of the caller.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                how.access | SYNCHRONIZE,
                &attributes,
                &mut status_block,
                ptr::null(),
                FILE_ATTRIBUTE_NORMAL,
                how.share,
                how.disposition,
                // With the privileges of a backup, a list that shuts this program out does not.
                how.options
                    | FILE_OPEN_REPARSE_POINT
                    | FILE_SYNCHRONOUS_IO_NONALERT
                    | FILE_OPEN_FOR_BACKUP_INTENT,
                ptr::null(),
                0,
            )
        };
        if status < 0 {
            return Err(status_error(status));
        }
        // SAFETY: a handle just opened, owned by the file from now on.
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}

/// Whether the open file or folder is a junction, a symbolic link or anything else that stands
/// for another path. Other reparse points, as those of files kept online, are not.
pub(crate) fn redirects(file: &File) -> Result<bool, Failure> {
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: the handle is open and the structure has the size of this class.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            (&raw mut tag).cast(),
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if done == 0 {
        return Err(failure(&io::Error::last_os_error()));
    }
    Ok(tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && tag.ReparseTag & NAME_SURROGATE != 0)
}

/// Most links followed before a path is given up.
const MAX_LINKS: usize = 32;
/// Reparse tags of the two kinds of link whose target can be read.
const MOUNT_POINT: u32 = 0xA000_0003;
const SYMLINK: u32 = 0xA000_000C;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
/// Most bytes of the data of a reparse point.
const MAX_REPARSE_BYTES: usize = 16 * 1024;

/// What was opened, held where it is.
#[derive(Debug)]
pub struct Reached {
    pub file: File,
    /// The path it was reached by, with no junction, symbolic link or mounted disk in it: what
    /// reads it by name reaches the same. A disk without a letter is named `\\?\Volume{..}`.
    pub path: String,
}

/// Opens what is at `path` on a disk of this PC, one name at a time inside the folder before it.
/// A junction, a symbolic link or a mounted disk on the way, or at the end, is not followed: it
/// is an error of kind `Unsupported`. With `read` it is opened to be
/// read and cannot be renamed or deleted while it is open; without, only its attributes are
/// asked for, which no lock refuses. Either way no folder that leads to it can be renamed while
/// it is open.
pub fn open_unredirected(path: &str, read: bool) -> io::Result<Reached> {
    reach(path, read, false)
}

/// [`open_unredirected`], following junctions and symbolic links that stay on the disks of this
/// PC. Each is read through its own handle, so nothing swapped meanwhile is ever followed by
/// Windows, least of all to the network.
pub fn open_followed(path: &str, read: bool) -> io::Result<Reached> {
    reach(path, read, true)
}

fn unknown() -> io::Error {
    io::Error::other("what it is cannot be told")
}

fn refused(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, why)
}

fn reach(path: &str, read: bool, follow: bool) -> io::Result<Reached> {
    let any = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let open_root = |root: &str| {
        let root = match root.strip_prefix(r"\\?\") {
            Some(_) => root.to_owned(),
            None => format!(r"\\?\{root}"),
        };
        bounded(|| {
            OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(any)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&root)
        })
    };
    patience::new_file();
    let mut path = path.to_owned();
    'link: for _ in 0..MAX_LINKS {
        let root = root_length(&path);
        // Nothing is there: the file is missing, not out of reach.
        if root.is_some_and(|end| is_no_root(&path[..end])) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let Some(mut at) = root.filter(|&end| is_local(&path[..end])) else {
            return Err(refused("it is not on a disk of this PC"));
        };
        let mut opened = open_root(&path[..at])?;
        while at < path.len() {
            let end = path[at..].find('\\').map_or(path.len(), |found| at + found);
            if end == at {
                at += 1;
                continue;
            }
            let last = path[end..].bytes().all(|byte| byte == b'\\');
            let mut name = &path[at..end];
            // A stream of the last file is read by its name, once the file is reached.
            if last && let Some(colon) = name.find(':').filter(|&colon| colon > 0) {
                name = &name[..colon];
            }
            let (access, share) = match last {
                true if read => (FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE),
                _ => (FILE_READ_ATTRIBUTES, any),
            };
            let how = Open {
                access,
                share,
                disposition: FILE_OPEN,
                options: 0,
            };
            let child = open_in(&opened, name, &how)?;
            if !redirects(&child).map_err(|_| unknown())? {
                opened = child;
                at = end;
                continue;
            }
            let (target, relative) = link_of(&child)?;
            let rest = &path[at + name.len()..];
            let onto = |target: &str| match rest {
                "" => target.to_owned(),
                _ => format!("{}{rest}", target.trim_end_matches('\\')),
            };
            let next = match leads_to(&target, relative, &path[..at]) {
                // Also a disk mounted in a folder: any user can make a junction that reads the
                // same, and which of the two it is cannot be told for sure.
                _ if !follow => {
                    let why = "a junction, a symbolic link or a mounted disk is in the way";
                    return Err(refused(why));
                }
                Leads::To(target) => onto(&target),
                // By its letter, or else by its own name: never through the link.
                Leads::Volume(volume, inside) if local_volume(&volume) => {
                    let letter = letter_of(&volume);
                    onto(&format!("{}{inside}", letter.as_deref().unwrap_or(&volume)))
                }
                _ => return Err(refused("a link leads off the disks of this PC")),
            };
            path = next;
            continue 'link;
        }
        return Ok(Reached { file: opened, path });
    }
    Err(refused("too many links are in the way"))
}

/// Where a link leads.
#[derive(Debug, PartialEq)]
enum Leads {
    /// A path with a drive letter.
    To(String),
    /// A volume, `\\?\Volume{..}\`, and what follows it.
    Volume(String, String),
    /// A share, a device or anything else.
    Elsewhere,
}

/// Where the target of a link that is in `folder` leads, by its text alone.
fn leads_to(target: &str, relative: bool, folder: &str) -> Leads {
    let drive = |path: &str| file::is_drive_path(path);
    if relative {
        let Some(root) = root_length(folder) else {
            return Leads::Elsewhere;
        };
        let joined = match target.strip_prefix('\\') {
            Some(rooted) => format!("{}{rooted}", &folder[..root]),
            None => format!(r"{}\{target}", folder.trim_end_matches('\\')),
        };
        let joined = canonical(&joined);
        return if root_length(&joined).is_some() {
            Leads::To(joined)
        } else {
            Leads::Elsewhere
        };
    }
    let Some(rest) = target.strip_prefix(r"\??\") else {
        return Leads::Elsewhere;
    };
    if drive(rest) {
        return Leads::To(rest.to_owned());
    }
    let volume = rest
        .get(..7)
        .filter(|head| head.eq_ignore_ascii_case("Volume{"));
    match (volume, rest.split_once('\\')) {
        (Some(_), Some((volume, inside))) => {
            Leads::Volume(format!(r"\\?\{volume}\"), inside.to_owned())
        }
        _ => Leads::Elsewhere,
    }
}

/// The target in the data of a link, and whether it is relative to the folder of the link.
fn target_in(data: &[u8]) -> Option<(String, bool)> {
    let word = |at: usize| Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?));
    let tag = u32::from_le_bytes(data.get(..4)?.try_into().ok()?);
    let (start, relative) = match tag {
        MOUNT_POINT => (16, false),
        SYMLINK => (20, word(16)? & 1 != 0),
        _ => return None,
    };
    let from = start + usize::from(word(8)?);
    let name = data.get(from..from + usize::from(word(10)?))?;
    let units = name.as_chunks::<2>().0.iter();
    let units: Vec<u16> = units.map(|&unit| u16::from_le_bytes(unit)).collect();
    Some((String::from_utf16(&units).ok()?, relative))
}

/// [`target_in`] of the open link.
fn link_of(link: &File) -> io::Result<(String, bool)> {
    let mut data = vec![0u8; MAX_REPARSE_BYTES];
    let mut length = 0u32;
    // SAFETY: the handle is open, the output has the size passed, and the call is synchronous.
    let done = unsafe {
        DeviceIoControl(
            link.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            ptr::null(),
            0,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &raw mut length,
            ptr::null_mut(),
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    data.get(..length as usize)
        .and_then(target_in)
        .ok_or_else(|| refused("a link of a kind that cannot be read is in the way"))
}

/// Whether the volume `\\?\Volume{..}\` is a fixed or a removable disk of this PC.
fn local_volume(volume: &str) -> bool {
    // `DRIVE_REMOVABLE` and `DRIVE_FIXED`.
    let name: Vec<u16> = volume.encode_utf16().chain([0]).collect();
    // SAFETY: `name` is NUL-terminated.
    matches!(unsafe { GetDriveTypeW(name.as_ptr()) }, 2 | 3)
}

/// The root of the drive letter of the volume, if it has one.
fn letter_of(volume: &str) -> Option<String> {
    let name: Vec<u16> = volume.encode_utf16().chain([0]).collect();
    let mut paths = vec![0u16; 32 * 1024];
    let mut length = 0u32;
    // SAFETY: `name` is NUL-terminated and `paths` holds the number of units passed.
    let done = unsafe {
        GetVolumePathNamesForVolumeNameW(
            name.as_ptr(),
            paths.as_mut_ptr(),
            paths.len() as u32,
            &raw mut length,
        )
    };
    let paths = paths.get(..length as usize).filter(|_| done != 0)?;
    paths
        .split(|&unit| unit == 0)
        .filter_map(|path| String::from_utf16(path).ok())
        .find(|path| path.len() == 3 && file::is_drive_path(path))
}

/// What to do with a folder of a path that is not there.
#[derive(Clone, Copy)]
pub(super) enum Missing {
    Fail,
    Make,
    /// Also make the last one, with this security descriptor.
    MakeLast(*const SECURITY_DESCRIPTOR),
}

/// A folder and those above it, held open.
pub(super) struct Folders(Vec<File>);

impl Folders {
    /// The folder at the end of the path.
    pub(super) fn last(&self) -> &File {
        &self.0[self.0.len() - 1]
    }
}

const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;

/// Holds the folders of `path`, which is `X:\...`, from the root of the drive down. A link in
/// the way, or a file where a folder was, is `Changed`: the path was a real one when it was
/// told.
pub(super) fn folders(path: &str, missing: Missing) -> Result<Folders, Failure> {
    if !file::is_drive_path(path) {
        return Err(Failure::Refused);
    }
    file::enable_backup_privileges();
    let (root, rest) = path.split_at(3);
    let root = bounded(|| {
        OpenOptions::new()
            .access_mode(FOLDER_ACCESS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(format!(r"\\?\{root}"))
    })
    .map_err(|error| failure(&error))?;
    let mut held = vec![root];
    let mut names = rest.split('\\').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        let parent = &held[held.len() - 1];
        let last = names.peek().is_none();
        let descriptor = match missing {
            Missing::MakeLast(descriptor) if last => descriptor,
            _ => ptr::null(),
        };
        // The owner of the last one is read when it may have to be made.
        let extra = match missing {
            Missing::MakeLast(_) if last => READ_CONTROL,
            _ => 0,
        };
        let how = Open {
            access: FOLDER_ACCESS | extra,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            disposition: FILE_OPEN,
            options: 0,
        };
        let opened = match open_in(parent, name, &how) {
            Err(error)
                if error.kind() == io::ErrorKind::NotFound && !matches!(missing, Missing::Fail) =>
            {
                create_folder_in(parent, name, &how, descriptor).or_else(|error| {
                    // Another may have made it meanwhile.
                    open_in(parent, name, &how).map_err(|_| error)
                })
            }
            opened => opened,
        };
        let opened = opened.map_err(|error| failure(&error))?;
        if file::information(&opened)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0
            || redirects(&opened)?
        {
            return Err(Failure::Changed);
        }
        held.push(opened);
    }
    Ok(Folders(held))
}

/// Holds the folders above the file `path` and gives its name.
pub(super) fn parent_of(path: &str, missing: Missing) -> Result<(Folders, &str), Failure> {
    let (parent, name) = path.rsplit_once('\\').ok_or(Failure::Refused)?;
    // The root of a drive keeps its backslash.
    let parent = match parent.len() {
        2 => &path[..3],
        _ => parent,
    };
    Ok((folders(parent, missing)?, name))
}

/// Renames the open file to `name` inside the open `folder`, never over another file.
pub(super) fn rename_into(file: &File, folder: &File, name: &str) -> io::Result<()> {
    let name = units(name)?;
    let start = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    // The structure and its name; `u64` elements keep it aligned.
    let size = size_of::<FILE_RENAME_INFORMATION>() + name.len() * 2;
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: the buffer is aligned and holds the structure followed by the name. Everything
    // not written is zero: do not replace.
    unsafe {
        (*info).RootDirectory = folder.as_raw_handle();
        (*info).FileNameLength = (name.len() * 2) as u32;
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(start).cast::<u16>(),
            name.len(),
        );
    }
    bounded(|| {
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open and `buffer` holds `size` bytes.
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status_block,
                buffer.as_ptr().cast(),
                size as u32,
                FileRenameInformation,
            )
        };
        if status < 0 {
            return Err(status_error(status));
        }
        Ok(())
    })
}

/// Removes the file `name` of `folder`, which this program made and left behind.
pub(super) fn remove_leftover(folder: &File, name: &str) -> Result<(), Failure> {
    let how = Open {
        access: windows_sys::Win32::Storage::FileSystem::DELETE,
        share: 7,
        disposition: FILE_OPEN,
        options: 0,
    };
    match open_in(folder, name, &how) {
        Ok(found) => file::delete(&found).map_err(|error| failure(&error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(win32(error.raw_os_error().unwrap_or(-1) as u32)),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::fs::symlink_dir;
    use std::process::Command;

    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };

    use super::*;

    fn data(tag: u32, target: &str, flags: Option<u32>) -> Vec<u8> {
        let name: Vec<u8> = target.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut data = tag.to_le_bytes().to_vec();
        data.extend([0; 4]);
        for field in [0, name.len() as u16, 0, 0] {
            data.extend(field.to_le_bytes());
        }
        data.extend(flags.iter().flat_map(|flags| flags.to_le_bytes()));
        data.extend(name);
        data
    }

    #[test]
    fn the_target_is_read_from_the_data_of_a_junction_and_of_a_symbolic_link() {
        let target = r"\??\C:\Users\user";
        let junction = data(MOUNT_POINT, target, None);
        assert_eq!(target_in(&junction), Some((target.to_owned(), false)));
        let relative = data(SYMLINK, r"..\a", Some(1));
        assert_eq!(target_in(&relative), Some((r"..\a".to_owned(), true)));
        assert_eq!(target_in(&data(0xA000_001D, target, None)), None);
        assert_eq!(target_in(&junction[..20]), None);
    }

    #[test]
    fn only_drives_and_volumes_are_places_a_link_may_lead_to() {
        let folder = r"C:\Users\user\";
        let to = |path: &str| Leads::To(path.to_owned());
        let volume = r"Volume{01234567-0123-0123-0123-0123456789ab}";
        assert_eq!(leads_to(r"\??\D:\a", false, folder), to(r"D:\a"));
        assert_eq!(leads_to(r"..\a", true, folder), to(r"C:\Users\a"));
        assert_eq!(leads_to(r"\a", true, folder), to(r"C:\a"));
        for (inside, wanted) in [("", ""), (r"a\b", r"a\b")] {
            let target = format!(r"\??\{volume}\{inside}");
            let found = Leads::Volume(format!(r"\\?\{volume}\"), wanted.to_owned());
            assert_eq!(leads_to(&target, false, folder), found);
        }
        for elsewhere in [
            r"\??\UNC\server\share",
            r"\??\GLOBALROOT\Device\Mup\server\share",
            r"\\server\share",
            r"\Device\HarddiskVolume1\a",
        ] {
            assert_eq!(leads_to(elsewhere, false, folder), Leads::Elsewhere);
        }
    }

    /// A temporary folder of this test by its real path, removed when dropped. Its links are
    /// removed as links.
    struct Temp(String);

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn folder(name: &str) -> (Temp, String) {
        let name = format!("tripwarden-reach-{}-{name}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir_all(&dir).unwrap();
        let real = fs::canonicalize(dir).unwrap();
        let real = real
            .to_str()
            .unwrap()
            .trim_start_matches(r"\\?\")
            .to_owned();
        (Temp(real.clone()), real)
    }

    fn junction(from: &str, to: &str) {
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J", from, to])
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
    }

    #[test]
    fn junctions_are_followed_only_when_asked_and_what_is_reached_is_held() {
        let (_dir, root) = folder("junctions");
        let real = format!(r"{root}\real");
        fs::create_dir(&real).unwrap();
        fs::write(format!(r"{real}\a"), "x").unwrap();
        let (first, second) = (format!(r"{root}\first"), format!(r"{root}\second"));
        junction(&first, &real);
        junction(&second, &first);
        let through = format!(r"{second}\a");

        let error = open_unredirected(&through, false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        for read in [false, true] {
            let reached = open_followed(&through, read).unwrap();
            assert_eq!(reached.path, format!(r"{real}\a"));
            let moved = format!(r"{root}\moved");
            assert!(fs::rename(&real, &moved).is_err(), "it must be held");
        }
        let stream = open_followed(&format!("{through}:stream"), false).unwrap();
        assert_eq!(stream.path, format!(r"{real}\a:stream"));
        let gone = open_followed(&format!(r"{second}\no"), false).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);
    }

    /// A junction to the root of the disk of `folder`, as any user can make one.
    fn to_its_disk(link: &str, folder: &str) {
        let listed = Command::new("mountvol")
            .args([&folder[..3], "/L"])
            .output()
            .unwrap();
        let volume = String::from_utf8_lossy(&listed.stdout).trim().to_owned();
        junction(link, &volume);
    }

    #[test]
    fn a_junction_to_the_root_of_a_volume_is_a_link_like_any_other() {
        let (_dir, root) = folder("volume");
        fs::write(format!(r"{root}\a"), "x").unwrap();
        let link = format!(r"{root}\z");
        to_its_disk(&link, &root);
        let through = format!(r"{link}\{}\a", &root[3..]);

        let refused = open_unredirected(&through, false).map(|found| found.path);
        let followed = open_followed(&through, false).map(|found| found.path);
        // Removed as a link, whatever the test finds.
        fs::remove_dir(&link).unwrap();
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert_eq!(followed.unwrap(), format!(r"{root}\a"));
    }

    #[test]
    fn a_file_waiting_to_be_deleted_is_a_missing_one() {
        let (_dir, root) = folder("pending");
        let path = format!(r"{root}\a");
        fs::write(&path, "x").unwrap();
        let held = OpenOptions::new()
            .access_mode(DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .unwrap();
        let delete = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the handle is open and the structure has the size of this class.
        let done = unsafe {
            SetFileInformationByHandle(
                held.as_raw_handle(),
                FileDispositionInfo,
                (&raw const delete).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        };
        assert_ne!(done, 0);
        let error = open_followed(&path, false).unwrap_err();
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_DELETE_PENDING as i32),
            "{error}"
        );
    }

    #[test]
    fn a_link_to_a_share_is_not_followed() {
        let (_dir, root) = folder("share");
        let link = format!(r"{root}\link");
        // Making it needs a privilege; it connects to nothing.
        if symlink_dir(r"\\server\share", &link).is_err() {
            println!("no privilege to make a symbolic link: not tested");
            return;
        }
        let error = open_followed(&format!(r"{link}\a"), false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
