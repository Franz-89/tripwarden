#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};
use tripwarden_win::{RawFileFacts, file_facts};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, SetFileAttributesW,
};

struct TempDirGuard {
    dir: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tripwarden-test-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temporary test directory");
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = set_attributes(&self.dir, FILE_ATTRIBUTE_NORMAL);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn set_attributes(path: &Path, attrs: u32) -> bool {
    let wide = to_wide_null(path.as_os_str());
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
    unsafe { SetFileAttributesW(wide.as_ptr(), attrs) != 0 }
}

#[test]
fn facts_of_missing_file_are_unknown() {
    let missing = std::env::temp_dir().join(format!(
        "tripwarden-definitely-missing-{}.exe",
        std::process::id()
    ));
    let _ = fs::remove_file(&missing);

    let facts = file_facts(&missing);
    assert_eq!(
        facts,
        RawFileFacts {
            sha256: None,
            signed: None,
            signer: None,
            from_internet: None,
            hidden: None,
        }
    );
}

#[test]
fn facts_of_system_binary() {
    let path = Path::new(r"C:\Windows\System32\notepad.exe");
    let facts = file_facts(path);

    assert_eq!(
        facts.signed,
        Some(true),
        "notepad.exe should be catalog-signed"
    );
    assert!(
        facts.signer.as_deref().is_some_and(|s| !s.is_empty()),
        "expected non-empty signer for notepad.exe, got {:?}",
        facts.signer
    );
    assert!(facts.sha256.is_some(), "expected SHA-256 for notepad.exe");
    assert_eq!(facts.from_internet, Some(false));
    assert_eq!(facts.hidden, Some(false));
}

#[test]
fn facts_of_unsigned_file_motw_and_hidden() {
    let temp = TempDirGuard::new("motw-hidden");
    let file_path = temp.path().join("sample.bin");
    let payload = b"tripwarden file_facts test payload\n";

    {
        let mut f = File::create(&file_path).expect("create sample file");
        f.write_all(payload).expect("write payload");
    }

    let expected_hash: [u8; 32] = Sha256::digest(payload).into();
    let facts = file_facts(&file_path);
    assert_eq!(facts.sha256, Some(expected_hash));
    assert_eq!(facts.signed, Some(false));
    assert_eq!(facts.signer, None);
    assert_eq!(facts.from_internet, Some(false));
    assert_eq!(facts.hidden, Some(false));

    // Attach Zone.Identifier ADS with ZoneId=3 (Internet).
    let mut ads = file_path.as_os_str().to_os_string();
    ads.push(":Zone.Identifier");
    fs::write(&ads, "[ZoneTransfer]\r\nZoneId=3\r\n").expect("write Zone.Identifier");
    assert_eq!(file_facts(&file_path).from_internet, Some(true));

    // ZoneId=4 (Restricted sites) also counts as from the Internet.
    fs::write(&ads, "[ZoneTransfer]\r\nZoneId=4\r\n").expect("write Zone.Identifier");
    assert_eq!(file_facts(&file_path).from_internet, Some(true));

    // ZoneId=2 (Trusted sites) is not from the Internet.
    fs::write(&ads, "[ZoneTransfer]\r\nZoneId=2\r\n").expect("write Zone.Identifier");
    assert_eq!(file_facts(&file_path).from_internet, Some(false));

    // Hidden attribute on the file itself.
    assert!(set_attributes(&file_path, FILE_ATTRIBUTE_HIDDEN));
    assert_eq!(file_facts(&file_path).hidden, Some(true));

    // Clear hidden on file, set hidden on parent folder.
    assert!(set_attributes(&file_path, FILE_ATTRIBUTE_NORMAL));
    assert_eq!(file_facts(&file_path).hidden, Some(false));
    assert!(set_attributes(temp.path(), FILE_ATTRIBUTE_HIDDEN));
    assert_eq!(file_facts(&file_path).hidden, Some(true));
}
