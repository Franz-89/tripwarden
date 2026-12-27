//! Fake hashes and disposable folders shared by the integration tests.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::Sha256;

/// A folder under the system temporary directory, removed on drop.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "tripwarden-intel-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Names of the files in the folder, sorted.
    pub fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn fake(i: u64) -> Sha256 {
    Sha256(Hasher::digest(i.to_le_bytes()).into())
}

pub fn text(hashes: impl IntoIterator<Item = u64>) -> String {
    hashes
        .into_iter()
        .map(|i| format!("{}\n", fake(i)))
        .collect()
}

/// Offset of the last record that starts with `signature`.
fn last(zip: &[u8], signature: &[u8; 4]) -> usize {
    zip.windows(4).rposition(|w| w == signature).unwrap()
}

/// The one-entry `zip`, without a comment, with its directory header repeated to `copies` of it,
/// and an end record that declares `declared` entries.
pub fn repeat_header(zip: &[u8], copies: usize, declared: u16) -> Vec<u8> {
    let start = last(zip, b"PK\x01\x02");
    let end = last(zip, b"PK\x05\x06");
    let directory = zip[start..end].repeat(copies);
    let mut out = zip[..start].to_vec();
    out.extend_from_slice(&directory);
    let mut record = zip[end..].to_vec();
    record[8..10].copy_from_slice(&declared.to_le_bytes());
    record[10..12].copy_from_slice(&declared.to_le_bytes());
    record[12..16].copy_from_slice(&(directory.len() as u32).to_le_bytes());
    out.extend(record);
    out
}
