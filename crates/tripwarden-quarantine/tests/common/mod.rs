//! What the tests of both directions need. Containers are also built and patched here, from the
//! documented offsets, so that the layout is checked independently of the crate.

// Each test binary uses its own part of these helpers.
#![allow(dead_code)]

use std::io::{self, Read, Write};

use sha2::Digest;
use tripwarden_core::{Sha256, Timestamp, WinPath};
use tripwarden_quarantine::{Metadata, Stream, seal};

pub const KEY: [u8; 32] = [0x5a; 32];
pub const FILE: &[u8] = b"content of a quarantined file, long enough to matter";

pub fn digest(bytes: &[u8]) -> Sha256 {
    Sha256(sha2::Sha256::digest(bytes).into())
}

pub fn metadata(file: &[u8]) -> Metadata {
    Metadata {
        path: WinPath::new(r"C:\Temp\tool.exe"),
        sha256: digest(file),
        size: file.len() as u64,
        created: 1,
        modified: u64::MAX,
        accessed: 134_000_000_000_000_000,
        attributes: 0x2021,
        security: vec![0, 1, 0xfe, 0xff],
        finding: u64::MAX,
        quarantined_at: Timestamp(-1),
    }
}

pub fn streams() -> Vec<Stream> {
    vec![
        Stream {
            name: "Zone.Identifier".into(),
            content: b"[ZoneTransfer]\r\nZoneId=3\r\n".to_vec(),
        },
        Stream {
            name: "empty".into(),
            content: Vec::new(),
        },
    ]
}

pub fn container(file: &[u8], streams: &[Stream]) -> Vec<u8> {
    let mut out = Vec::new();
    seal(file, &metadata(file), streams, KEY, &mut out).unwrap();
    out
}

/// Recomputes both checks after a deliberate change, so that what refuses the container is the
/// limit or the comparison under test and not a checksum.
pub fn rehash(container: &mut [u8]) {
    let metadata_len = u32::from_le_bytes(container[12..16].try_into().unwrap()) as usize;
    let check = 56 + metadata_len;
    if check + 32 <= container.len() {
        let first = digest(&container[..check]).0;
        container[check..check + 32].copy_from_slice(&first);
    }
    let end = container.len() - 32;
    let last = digest(&container[..end]).0;
    container[end..].copy_from_slice(&last);
}

/// A container whose metadata is replaced by `json`, with consistent lengths and checks.
pub fn with_json(json: &[u8], content_len: u64) -> Vec<u8> {
    let mut out = b"TWQUAR\x1a\n".to_vec();
    out.extend(1u32.to_le_bytes());
    out.extend(u32::try_from(json.len()).unwrap().to_le_bytes());
    out.extend(content_len.to_le_bytes());
    out.extend(KEY);
    out.extend_from_slice(json);
    out.extend(digest(&out).0);
    out.extend([0; 32]);
    out
}

/// Delivers three bytes at a time and is interrupted before each delivery, as a pipe may.
pub struct Trickle<'a> {
    pub data: &'a [u8],
    pub interrupted: bool,
}

impl<'a> Trickle<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            interrupted: false,
        }
    }
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = buf.len().min(3);
        self.data.read(&mut buf[..n])
    }
}

/// Reads `data`, then fails instead of ending.
pub struct Broken<'a>(pub &'a [u8]);

impl Read for Broken<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf)? {
            0 => Err(io::ErrorKind::PermissionDenied.into()),
            n => Ok(n),
        }
    }
}

/// A disk with room for `0` more bytes.
pub struct Full(pub usize);

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let n = buf.len().min(self.0);
        self.0 -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
