//! Folders and files that a user controls, opened by name inside the folder before them,
//! without following a junction or a symbolic link on the way: whatever is swapped meanwhile,
//! nothing leads elsewhere, least of all to the network.

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::offset_of;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;

use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_ID_BOTH_DIR_INFO,
    FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TRAVERSE, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
    GetFileInformationByHandleEx,
};

use crate::actions::relative::{Open, open_in, redirects};
use crate::winpath::{is_local, is_online_only, patience};

const FOLDER_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
/// Nobody is kept from renaming or deleting: what is opened inside a folder stays inside it.
const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// Opens `name` inside `folder`, refusing what stands for another path.
fn child(folder: &File, name: &str, access: u32) -> io::Result<File> {
    let how = Open {
        access,
        share: SHARE,
        disposition: FILE_OPEN,
        options: 0,
    };
    let file = open_in(folder, name, &how)?;
    if redirects(&file).map_err(|_| io::Error::other("what it is cannot be told"))? {
        let link = "a link is in the way";
        return Err(io::Error::new(io::ErrorKind::Unsupported, link));
    }
    Ok(file)
}

fn is_folder(file: &File) -> io::Result<bool> {
    Ok(file.metadata()?.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0)
}

pub(super) fn subfolder(folder: &File, name: &str) -> io::Result<File> {
    patience::new_file();
    let file = child(folder, name, FOLDER_ACCESS)?;
    if !is_folder(&file)? {
        return Err(io::Error::other("not a folder"));
    }
    Ok(file)
}

/// The file `name` of `folder`, opened to be read.
pub(super) fn file_in(folder: &File, name: &str) -> io::Result<File> {
    patience::new_file();
    let file = child(folder, name, FILE_GENERIC_READ)?;
    let attributes = file.metadata()?.file_attributes();
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::other("a folder"));
    }
    // Reading it would download it.
    if is_online_only(attributes) {
        return Err(io::Error::other("its content is elsewhere"));
    }
    Ok(file)
}

/// The folder at `path`, which is `X:\...` on a drive of this PC.
pub(super) fn folder(path: &str) -> io::Result<File> {
    let drive = matches!(path.as_bytes(), [d, b':', b'\\', ..] if d.is_ascii_alphabetic());
    if !drive || !is_local(&path[..3]) {
        return Err(io::Error::other("not on a disk of this PC"));
    }
    let (root, rest) = path.split_at(3);
    patience::new_file();
    let mut folder = patience::bounded(|| {
        OpenOptions::new()
            .access_mode(FOLDER_ACCESS)
            .share_mode(SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(format!(r"\\?\{root}"))
    })?;
    for name in rest.split('\\').filter(|name| !name.is_empty()) {
        folder = subfolder(&folder, name)?;
    }
    Ok(folder)
}

/// The file at `path`, opened to be read.
pub(super) fn file(path: &str) -> io::Result<File> {
    let (parent, name) = path
        .rsplit_once('\\')
        .ok_or_else(|| io::Error::other("not a path of a file"))?;
    // The root of a drive keeps its backslash.
    let parent = match parent.len() {
        2 => &path[..3],
        _ => parent,
    };
    file_in(&folder(parent)?, name)
}

/// Gives `each` the name of everything in the open `folder` and whether it is a folder, until
/// it says to stop.
pub(super) fn entries(folder: &File, mut each: impl FnMut(String, bool) -> bool) -> io::Result<()> {
    patience::new_file();
    // `u64` elements keep the entries aligned.
    let mut buffer = vec![0u64; 8 * 1024];
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        let listed = patience::bounded(|| {
            // SAFETY: the handle is open and `buffer` holds the number of bytes passed.
            let done = unsafe {
                GetFileInformationByHandleEx(
                    folder.as_raw_handle(),
                    class,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * 8) as u32,
                )
            };
            if done == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
        match listed {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) => {
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        class = FileIdBothDirectoryInfo;
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut at = 0;
        loop {
            let dword = |offset: usize| {
                let bytes = bytes.get(at + offset..at + offset + 4)?;
                Some(u32::from_le_bytes(bytes.try_into().ok()?))
            };
            let next = dword(offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset));
            let attributes = dword(offset_of!(FILE_ID_BOTH_DIR_INFO, FileAttributes));
            let length = dword(offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength));
            let (Some(next), Some(attributes), Some(length)) = (next, attributes, length) else {
                break;
            };
            let start = at + offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            let Some(name) = bytes.get(start..start + length as usize) else {
                break;
            };
            let units = name.as_chunks::<2>().0.iter();
            let units: Vec<u16> = units.map(|&unit| u16::from_le_bytes(unit)).collect();
            let name = String::from_utf16_lossy(&units);
            let folder = attributes & FILE_ATTRIBUTE_DIRECTORY != 0;
            if name != "." && name != ".." && !each(name, folder) {
                return Ok(());
            }
            if next == 0 {
                break;
            }
            at += next as usize;
        }
    }
}
