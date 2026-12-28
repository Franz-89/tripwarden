//! The user's key for the hash list, kept for the service in one file that only the system and
//! administrators may open. No error carries any part of it.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use tripwarden_intel::ApiKey;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, READ_CONTROL,
};

use crate::access::{self, Descriptor};

/// Owned by administrators; the system and administrators only; nothing inherited.
const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// Far more than a key takes.
const MAX_FILE_BYTES: u64 = 1024;

/// Why the key was not saved or read.
#[derive(Debug)]
pub enum KeyFileError {
    /// A link, a folder or anything else that is not an ordinary file.
    NotAFile,
    /// Another may have read or written the file: its owner or its access list says so.
    Untrusted,
    TooLarge,
    /// The text is not a key.
    Invalid,
    Io(io::Error),
}

impl fmt::Display for KeyFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAFile => f.write_str("the key file is not an ordinary file"),
            Self::Untrusted => f.write_str("the key file is open to others than administrators"),
            Self::TooLarge => f.write_str("the key file is too large"),
            Self::Invalid => f.write_str("this is not a key for the hash list"),
            Self::Io(error) => write!(f, "cannot use the key file: {error}"),
        }
    }
}

impl std::error::Error for KeyFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for KeyFileError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A new file with the security descriptor in `sddl`, which no other may open until it is closed.
pub(crate) fn create(path: &Path, sddl: &str) -> io::Result<File> {
    let descriptor = Descriptor::new(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let path = wide(path);
    // SAFETY: a NUL-terminated path and a descriptor that both outlive the call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a handle just opened, owned by the file from now on.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

/// Gives `from` the name `to`, replacing what has it, and returns when the disk knows it.
fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (wide(from), wide(to));
    let how = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    // SAFETY: two NUL-terminated paths.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), how) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Writes the key to `path`, replacing what is there at once or not at all. The folder must exist
/// and should be one in which only the system and administrators may write.
///
/// The key is given as text, which must be one that [`ApiKey::new`] takes: an [`ApiKey`] does
/// not give its text back.
pub fn save(path: &Path, key: &str) -> Result<(), KeyFileError> {
    let key = key.trim();
    ApiKey::new(key).map_err(|_| KeyFileError::Invalid)?;

    static SAVES: AtomicU32 = AtomicU32::new(0);
    let mut name = path
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
        .to_owned();
    let number = SAVES.fetch_add(1, Ordering::Relaxed);
    name.push(format!(".{}-{number}.new", std::process::id()));
    let new = path.with_file_name(name);

    let mut file = create(&new, FILE_SDDL)?;
    let written = file
        .write_all(key.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let saved = written.and_then(|()| replace(&new, path));
    if saved.is_err() {
        let _ = fs::remove_file(&new);
    }
    Ok(saved?)
}

/// The key at `path`; `None` when there is no file.
pub fn load(path: &Path) -> Result<Option<ApiKey>, KeyFileError> {
    // A link is opened itself, and so is a folder, to tell them from a file.
    let opened = OpenOptions::new()
        .access_mode(GENERIC_READ | READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let attributes = file.metadata()?.file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(KeyFileError::NotAFile);
    }
    if !access::trusted(&file, u32::MAX)? {
        return Err(KeyFileError::Untrusted);
    }
    let mut content = Vec::new();
    // One byte more than the limit tells a file that is too long from one that just fits.
    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut content)?;
    if content.len() as u64 > MAX_FILE_BYTES {
        return Err(KeyFileError::TooLarge);
    }
    str::from_utf8(&content)
        .ok()
        .and_then(|text| ApiKey::new(text).ok())
        .map(Some)
        .ok_or(KeyFileError::Invalid)
}

/// Removes the file at `path`, which may already be gone.
pub fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::fs::symlink_file;
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;

    const KEY: &str = "Secret-test_key-123";

    /// A folder of one test, removed on drop.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("tripwarden-key-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn key(&self) -> PathBuf {
            self.0.join("key")
        }

        fn names(&self) -> Vec<String> {
            fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn file_with(path: &Path, sddl: &str, content: &[u8]) {
        create(path, sddl).unwrap().write_all(content).unwrap();
    }

    /// The identifier of the account that runs the tests.
    fn own_sid() -> String {
        let output = Command::new("whoami")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let sid = text.trim().rsplit(',').next().unwrap();
        sid.trim_matches('"').to_owned()
    }

    fn refusal(path: &Path) -> KeyFileError {
        let error = load(path).unwrap_err();
        assert!(!format!("{error} {error:?}").contains(KEY));
        error
    }

    #[test]
    fn saves_replaces_loads_and_removes() {
        let folder = Folder::new("round");
        let path = folder.key();
        assert!(load(&path).unwrap().is_none());
        save(&path, "first").unwrap();
        save(&path, &format!(" {KEY}\r\n")).unwrap();
        assert!(load(&path).unwrap() == Some(ApiKey::new(KEY).unwrap()));
        assert_eq!(fs::read_to_string(&path).unwrap(), KEY);
        assert_eq!(folder.names(), ["key"]);
        remove(&path).unwrap();
        remove(&path).unwrap();
        assert!(load(&path).unwrap().is_none());
    }

    #[test]
    fn inherits_nothing_from_its_folder() {
        let parent = Folder::new("inherit");
        let granted = Command::new("icacls")
            .arg(&parent.0)
            .args(["/grant", "*S-1-1-0:(OI)(CI)F", "/q"])
            .output()
            .unwrap();
        assert!(granted.status.success());
        let plain = parent.0.join("plain");
        fs::write(&plain, KEY).unwrap();
        assert!(matches!(refusal(&plain), KeyFileError::Untrusted));
        save(&parent.key(), KEY).unwrap();
        assert!(load(&parent.key()).unwrap().is_some());
    }

    #[test]
    fn refuses_a_file_that_others_may_read_or_write() {
        let folder = Folder::new("others");
        for (name, rights) in [("read", "FR"), ("write", "FW")] {
            let path = folder.0.join(name);
            let sddl = format!("{FILE_SDDL}(A;;{rights};;;BU)");
            file_with(&path, &sddl, KEY.as_bytes());
            assert!(matches!(refusal(&path), KeyFileError::Untrusted), "{name}");
        }
    }

    #[test]
    fn refuses_a_file_of_another_owner() {
        let folder = Folder::new("owner");
        let sddl = format!("O:{}D:P(A;;FA;;;SY)(A;;FA;;;BA)", own_sid());
        file_with(&folder.key(), &sddl, KEY.as_bytes());
        assert!(matches!(refusal(&folder.key()), KeyFileError::Untrusted));
    }

    #[test]
    fn refuses_links_and_folders() {
        let folder = Folder::new("link");
        let target = folder.0.join("target");
        save(&target, KEY).unwrap();
        symlink_file(&target, folder.key()).unwrap();
        assert!(matches!(refusal(&folder.key()), KeyFileError::NotAFile));
        // Replacing the link leaves what it pointed to.
        save(&folder.key(), "another").unwrap();
        assert!(load(&target).unwrap() == Some(ApiKey::new(KEY).unwrap()));
        assert!(matches!(refusal(&folder.0), KeyFileError::NotAFile));
    }

    #[test]
    fn refuses_what_is_too_large_or_not_a_key() {
        let folder = Folder::new("content");
        let cases: [(&str, Vec<u8>); 4] = [
            ("large", vec![b' '; 1025]),
            ("text", format!("{KEY}/..").into_bytes()),
            ("bytes", vec![0xff, 0xfe]),
            ("empty", Vec::new()),
        ];
        for (name, content) in cases {
            let path = folder.0.join(name);
            file_with(&path, FILE_SDDL, &content);
            let error = refusal(&path);
            match name {
                "large" => assert!(matches!(error, KeyFileError::TooLarge)),
                _ => assert!(matches!(error, KeyFileError::Invalid), "{name}"),
            }
        }
        let error = save(&folder.key(), "not a key/").unwrap_err();
        assert!(matches!(error, KeyFileError::Invalid));
        assert!(!folder.key().exists());
    }

    #[test]
    fn leaves_nothing_behind_when_it_cannot_replace() {
        let folder = Folder::new("fail");
        fs::create_dir(folder.key()).unwrap();
        let error = save(&folder.key(), KEY).unwrap_err();
        assert!(!format!("{error} {error:?}").contains(KEY));
        assert_eq!(folder.names(), ["key"]);
    }
}
