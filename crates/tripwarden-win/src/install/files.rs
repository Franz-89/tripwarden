//! The files and folders of an installation. Where they are is given, so that tests use a
//! folder of their own.
//!
//! An attacker without rights may have made either folder first. What another made is never
//! taken over: it is renamed out of the way, and a new folder is made with its security from
//! the start. What we keep holding cannot be renamed or replaced while we work.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tripwarden_intel::{CurrentError, current_rules};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE};
use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    GetFileInformationByHandle, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

use super::flow::{Data, Disk, Folder, PROGRAMS, Program, Step};
use super::requests::{create_folder, insistent, move_new, patient, remove, remove_if_there};
use crate::access::{self, Descriptor};
use crate::{sandbox, secret_key};

mod replacing;

/// Full control for the system and administrators only; users and the analyzer's kind of
/// container may read and run. Nothing is inherited from above.
pub(super) const PROGRAM_FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)\
                                   (A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)";
pub(super) const PROGRAM_FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)\
                                 (A;;0x1200a9;;;AC)(A;;0x1200a9;;;S-1-15-2-2)";
/// The system and administrators only, as the service itself makes it.
pub const DATA_FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Every right that changes a folder or what is in it.
pub(super) const CHANGES: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

const RULES: &str = "rules.bin";
/// The folder of the rules the service downloads.
const DOWNLOADED_RULES: &str = "rules";
const LOCK: &str = "Tripwarden.lock";
/// So that no user can hold it when a run could not remove it.
const LOCK_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
const QUARANTINE: &str = "quarantine";
const NEW: &str = ".new";
const OLD: &str = ".old";
/// Of a new version that was taken away again.
const BACK: &str = ".new-back";
const REMOVED: &str = ".removed-";

/// Keeps other installations out while it is there.
struct Lock {
    path: PathBuf,
    file: Option<File>,
}

impl Drop for Lock {
    fn drop(&mut self) {
        // Closed first: another run that takes it now keeps it from being removed.
        drop(self.file.take());
        let _ = remove_if_there(&self.path);
    }
}

pub(crate) struct Files {
    /// The running program: the programs to install are beside it.
    running: PathBuf,
    program: PathBuf,
    data: PathBuf,
    at_restart: fn(&Path) -> io::Result<()>,
    sources: Vec<(Program, File)>,
    held: Vec<File>,
    /// The folder of the programs, held so that names can be added to it.
    names: Option<File>,
    /// Ends the names of the files this run makes beside the programs.
    run: String,
    lock: Option<Lock>,
    /// The programs put in place, with where the one before went.
    switched: Vec<(Program, Option<PathBuf>)>,
}

/// A folder as it is found.
pub(super) enum Found {
    Missing,
    /// Made by the system or an administrator and open to no other; held.
    Ours(File),
    /// Made by another, open to others, a link or not a folder.
    Foreign,
}

impl Files {
    pub fn new(
        running: PathBuf,
        program: PathBuf,
        data: PathBuf,
        at_restart: fn(&Path) -> io::Result<()>,
    ) -> Self {
        Self {
            running,
            program,
            data,
            at_restart,
            sources: Vec::new(),
            held: Vec::new(),
            names: None,
            run: unique(),
            lock: None,
            switched: Vec::new(),
        }
    }

    fn installed(&self, program: Program) -> PathBuf {
        self.program.join(program.file_name())
    }

    fn staged(&self, program: Program) -> PathBuf {
        self.beside(program, NEW)
    }

    /// Whether the programs to install are the installed ones themselves.
    fn in_place(&self) -> bool {
        let real = |path: &Path| patient(|| fs::canonicalize(path));
        matches!(
            (self.running.parent().map(real), real(&self.program)),
            (Some(Ok(source)), Ok(installed)) if source == installed
        )
    }

    /// Removes what earlier steps, or an interrupted run, left beside the programs. A program
    /// that was replaced is kept when nothing has taken its place, unless `all` is removed.
    fn remove_leftovers(&self, all: bool, told: &mut Vec<String>) {
        let Ok(entries) = patient(|| fs::read_dir(&self.program)) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let left = PROGRAMS.iter().any(|&program| {
                name.strip_prefix(program.file_name()).is_some_and(|rest| {
                    rest.starts_with(NEW)
                        || rest.starts_with(REMOVED)
                        || (rest.starts_with(OLD) && (all || self.installed(program).exists()))
                })
            });
            if !left {
                continue;
            }
            // A program that is still running cannot be deleted.
            if remove_if_there(&entry.path()).is_err() {
                told.push(match (self.at_restart)(&entry.path()) {
                    Ok(()) => format!("{name} is in use: Windows deletes it at its next start"),
                    Err(error) => format!("{name} could not be deleted: {error}"),
                });
            }
        }
    }
}

impl Disk for Files {
    fn lock(&mut self) -> Step {
        // In Program Files itself, where no ordinary user can make it first, and there before
        // and after the folder of the programs. A named object could be taken by anyone.
        let path = self.program.with_file_name(LOCK);
        let mut how = OpenOptions::new();
        how.write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let made = match patient(|| secret_key::create(&path, LOCK_SDDL)) {
            // Left by a run that was interrupted, or held by one that is not.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                patient(|| how.open(&path))
            }
            made => made,
        };
        let file = made.map_err(|error| {
            format!(
                "another installation or removal is already running, or {} cannot be made: \
                 {error}. Nothing was changed.",
                path.display()
            )
        })?;
        self.lock = Some(Lock {
            path,
            file: Some(file),
        });
        // The folder may be held by another: tried again when it is prepared.
        let _ = self.repair();
        Ok(())
    }

    fn open_sources(&mut self) -> Step {
        let named = self
            .running
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(Program::Service.file_name()));
        let folder = self.running.parent().filter(|_| named).ok_or_else(|| {
            format!(
                "run the program under its name, {}, beside {} and {}",
                Program::Service.file_name(),
                Program::Analyzer.file_name(),
                Program::Window.file_name()
            )
        })?;
        self.sources.clear();
        for program in PROGRAMS {
            let path = folder.join(program.file_name());
            let failed = |error: io::Error| format!("{} cannot be read: {error}", path.display());
            let mut how = OpenOptions::new();
            how.access_mode(GENERIC_READ)
                // Nobody writes, renames or deletes it until it has been copied.
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let file = patient(|| how.open(&path)).map_err(failed)?;
            let attributes = file.metadata().map_err(failed)?.file_attributes();
            if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(format!("{} is not an ordinary file", path.display()));
            }
            self.sources.push((program, file));
        }
        Ok(())
    }

    fn prepare(&mut self, folder: Folder) -> Step<Vec<String>> {
        let (path, sddl, forbidden) = match folder {
            Folder::Program => (&self.program, PROGRAM_FOLDER_SDDL, CHANGES),
            Folder::Data => (&self.data, DATA_FOLDER_SDDL, u32::MAX),
        };
        let failed = |error: io::Error| format!("{} cannot be used: {error}", path.display());
        let mut told = Vec::new();
        match inspect(path, forbidden).map_err(failed)? {
            Found::Ours(held) => {
                self.held.push(held);
                if folder == Folder::Program {
                    self.names = Some(self.hold_names()?);
                }
                return Ok(told);
            }
            Found::Missing => {}
            Found::Foreign => {
                let aside = set_aside(path).map_err(|error| {
                    format!(
                        "{} was made by another or is open to others, and cannot be set aside \
                         (a program may be holding it): {error}. Delete or rename it and run \
                         this again.",
                        path.display()
                    )
                })?;
                told.push(format!(
                    "warning: {} was made by another or is open to others. Nothing in it is \
                     used: it is now {}",
                    path.display(),
                    aside.display()
                ));
            }
        }
        create_folder(path, sddl).map_err(failed)?;
        match inspect(path, forbidden).map_err(failed)? {
            Found::Ours(held) => self.held.push(held),
            _ => return Err(format!("{} changed while it was made", path.display())),
        }
        if folder == Folder::Program {
            self.names = Some(self.hold_names()?);
        }
        Ok(told)
    }

    fn stage(&mut self, program: Program) -> Step<Vec<String>> {
        let name = program.file_name();
        let failed = |error: io::Error| format!("{name} cannot be copied: {error}");
        if self.in_place() {
            return Ok(Vec::new());
        }
        let new = self.staged(program);
        let source = self
            .sources
            .iter_mut()
            .find(|(of, _)| *of == program)
            .map(|(_, file)| file)
            .ok_or_else(|| format!("{name} has not been opened"))?;
        source.rewind().map_err(failed)?;
        let made = patient(|| secret_key::create(&new, PROGRAM_FILE_SDDL));
        let mut copy = made.map_err(failed)?;
        let read = digest(source, &mut copy).map_err(failed)?;
        copy.sync_all().map_err(failed)?;
        drop(copy);
        // What is on the disk, not what was meant to be written there.
        let written = insistent(|| File::open(&new))
            .and_then(|mut file| digest(&mut file, &mut io::sink()))
            .map_err(failed)?;
        if written != read {
            return Err(format!("the copy of {name} differs from the program"));
        }
        Ok(vec![format!("{name}: SHA-256 {written}")])
    }

    fn switch_in(&mut self) -> Step {
        if self.in_place() {
            return Ok(());
        }
        self.put_in()
    }

    fn switch_back(&mut self) -> Step {
        self.put_back()
    }

    fn finish(&mut self) -> Vec<String> {
        let mut told = Vec::new();
        self.switched.clear();
        self.remove_leftovers(false, &mut told);
        told
    }

    fn grant_rules(&mut self) -> Step {
        let grant = |path: &Path| grant_rules(path).map_err(|error| error.to_string());
        grant(&self.data.join(RULES))?;
        match current_rules(&self.data.join(DOWNLOADED_RULES)) {
            Ok(Some(current)) => grant(&current.path),
            // Damaged ones are rebuilt by the service, which then grants the new file.
            Ok(None) | Err(CurrentError::Damaged) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn data(&mut self) -> Step<Data> {
        let failed = |error: io::Error| format!("the data folder cannot be looked at: {error}");
        Ok(match inspect(&self.data, u32::MAX).map_err(failed)? {
            Found::Missing => Data::Missing,
            Found::Foreign => Data::Foreign,
            Found::Ours(_held) => Data::Ours {
                quarantined: count_files(&self.data.join(QUARANTINE)).map_err(failed)?,
            },
        })
    }

    fn remove_programs(&mut self) -> Step<Vec<String>> {
        let path = self.program.clone();
        let failed = |error: io::Error| format!("{} cannot be removed: {error}", path.display());
        let held = match inspect(&path, CHANGES).map_err(failed)? {
            Found::Missing => return Ok(Vec::new()),
            Found::Foreign => {
                return Err(format!(
                    "{} was not made by this program or is open to others: it is left alone",
                    path.display()
                ));
            }
            Found::Ours(held) => held,
        };
        let mut told = Vec::new();
        for program in PROGRAMS {
            let installed = self.installed(program);
            if let Err(error) = remove_if_there(&installed) {
                // Running, as this one may be. Under another name, so that a later
                // installation is not what Windows deletes.
                let aside = path.join(format!("{}{REMOVED}{}", program.file_name(), unique()));
                move_new(&installed, &aside).map_err(|_| failed(error))?;
            }
        }
        self.remove_leftovers(true, &mut told);
        drop(held);
        match remove(&path) {
            Ok(()) => told.push(format!("{} is removed", path.display())),
            Err(error) => {
                // Deleted at the next start too when by then nothing is left in it.
                let later = !told.is_empty() && (self.at_restart)(&path).is_ok();
                if !later {
                    told.push(format!("{} is left: {error}", path.display()));
                }
            }
        }
        Ok(told)
    }

    fn remove_data(&mut self) -> Step {
        let failed = |error: io::Error| format!("the data cannot be deleted: {error}");
        match inspect(&self.data, u32::MAX).map_err(failed)? {
            Found::Missing => return Ok(()),
            Found::Foreign => return Err("the data folder is not ours: it is left".into()),
            Found::Ours(_) => {}
        }
        // Removes links themselves and never follows them. The stored key is in the folder.
        // Without a time limit, as it may be large: no other can open anything in it.
        fs::remove_dir_all(&self.data).map_err(failed)
    }
}

pub(super) fn inspect(path: &Path, forbidden: u32) -> io::Result<Found> {
    let mut how = OpenOptions::new();
    how
        // Listing is asked for so that the share mode counts: for a handle that only reads
        // attributes and permissions it is not looked at.
        .access_mode(FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES)
        // Without `FILE_SHARE_DELETE`: while held it keeps its name.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match patient(|| how.open(path)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Found::Missing),
        // Not even its permissions may be read.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(Found::Foreign),
        Err(error) => return Err(error),
    };
    let attributes = file.metadata()?.file_attributes();
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || !access::trusted(&file, forbidden)?
    {
        return Ok(Found::Foreign);
    }
    Ok(Found::Ours(file))
}

/// Renames what is at `path`, a link itself and not what it points to.
fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".set-aside-{}", unique()));
    let aside = PathBuf::from(name);
    move_new(path, &aside)?;
    Ok(aside)
}

/// Lets the analyzer's container read the rules file, which keeps nothing inherited; without
/// the file there is nothing to do. Its folder grants the container nothing: passing through
/// a folder needs no permission of its own.
pub fn grant_rules(path: &Path) -> io::Result<()> {
    let opened = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and `information` receives one structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let other = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    // Another name of the same file would get the permission too.
    if information.dwFileAttributes & other != 0 || information.nNumberOfLinks != 1 {
        return Err(io::Error::other("the rules are not an ordinary file"));
    }
    // The owner too: an owner may always change the permissions.
    let sddl = format!(
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{})",
        sandbox::container_sid()?
    );
    let descriptor = Descriptor::new(&sddl)?;
    let (mut owner, mut dacl): (PSID, *mut ACL) = (ptr::null_mut(), ptr::null_mut());
    let (mut present, mut defaulted) = (0, 0);
    // SAFETY: the descriptor is valid; the pointers receive parts that live as long as it.
    let read = unsafe {
        GetSecurityDescriptorOwner(descriptor.as_ptr(), &mut owner, &mut defaulted) != 0
            && GetSecurityDescriptorDacl(
                descriptor.as_ptr(),
                &mut present,
                &mut dacl,
                &mut defaulted,
            ) != 0
    };
    if !read || present == 0 {
        return Err(io::Error::last_os_error());
    }
    let what = OWNER_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: the handle is open with the rights needed; the owner and the list are valid.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            what,
            owner,
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(())
}

/// Files below `folder`, links counted and not followed.
fn count_files(folder: &Path) -> io::Result<u64> {
    let ordinary = match fs::symlink_metadata(folder) {
        Ok(found) => found.is_dir(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    if !ordinary {
        return Ok(0);
    }
    let mut count = 0;
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        count += if entry.file_type()?.is_dir() {
            count_files(&entry.path())?
        } else {
            1
        };
    }
    Ok(count)
}

/// Copies `from` into `to` and returns the SHA-256 of what was read.
fn digest(from: &mut impl Read, to: &mut impl Write) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let length = from.read(&mut buffer)?;
        if length == 0 {
            break;
        }
        hasher.update(&buffer[..length]);
        to.write_all(&buffer[..length])?;
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// A part of a name that no earlier run has used.
fn unique() -> String {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis());
    format!("{now}-{}", COUNT.fetch_add(1, Ordering::Relaxed))
}

#[cfg(test)]
mod tests;
