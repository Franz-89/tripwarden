//! The container Tripwarden keeps quarantined files in.
//!
//! A container cannot be run, is not recognised as the program it holds, and gives the original
//! file back byte for byte, with what is needed to put it back where and how it was.
//!
//! **The encryption protects no secret.** The key is written in the header, so anyone holding a
//! container can read it. ChaCha20 is there only to make the content inert: no program in it can
//! be executed by mistake or matched by an antivirus. For each container the caller passes a new
//! random key; the nonce is fixed, because one key encrypts one container.
//!
//! The two checks recognise damage, not a deliberate change: whoever can write a container can
//! also recompute them. Only the service must be able to write where containers are kept.
//!
//! The crate opens no file and reads no clock: bytes go from a reader to a writer in blocks, and
//! times come from the caller.
//!
//! # Layout
//!
//! Numbers are little endian. `M` is the metadata length and `C` the content length.
//!
//! | Offset | Bytes | Content |
//! |---|---:|---|
//! | 0 | 8 | magic number, `TWQUAR\x1a\n` |
//! | 8 | 4 | version, 1 |
//! | 12 | 4 | `M` |
//! | 16 | 8 | `C` |
//! | 24 | 32 | key |
//! | 56 | `M` | [`Listing`] as JSON, in the clear |
//! | 56 + M | 32 | SHA-256 of everything before it |
//! | 88 + M | `C` | the file, then each alternate stream, encrypted as one |
//! | 88 + M + C | 32 | SHA-256 of everything before it |
//!
//! # Example
//!
//! ```
//! use sha2::Digest;
//! use tripwarden_core::{Sha256, Timestamp, WinPath};
//! use tripwarden_quarantine::{Metadata, Stream, open, seal};
//!
//! let file = b"the file";
//! let metadata = Metadata {
//!     path: WinPath::new(r"C:\Temp\tool.exe"),
//!     sha256: Sha256(sha2::Sha256::digest(file).into()),
//!     size: file.len() as u64,
//!     created: 134_000_000_000_000_000,
//!     modified: 134_000_000_000_000_000,
//!     accessed: 134_000_000_000_000_000,
//!     attributes: 0x20,
//!     security: Vec::new(),
//!     finding: 7,
//!     quarantined_at: Timestamp(1_800_000_000_000),
//! };
//! let streams = [Stream { name: "Zone.Identifier".into(), content: b"[ZoneTransfer]".to_vec() }];
//! let key = [7; 32]; // a new random key in real use
//!
//! let mut container = Vec::new();
//! seal(&file[..], &metadata, &streams, key, &mut container).unwrap();
//!
//! let mut restored = Vec::new();
//! let opened = open(&container[..], &mut restored).unwrap(); // trust `restored` only on `Ok`
//! assert_eq!(restored, file);
//! assert_eq!(opened.metadata, metadata);
//! assert_eq!(opened.streams, streams);
//! ```

#![forbid(unsafe_code)]

mod format;
mod open;
mod seal;

pub use format::{
    Invalid, Listing, MAX_FILE_BYTES, MAX_METADATA_BYTES, MAX_SECURITY_BYTES, MAX_STREAMS,
    MAX_STREAMS_BYTES, Metadata, Stream, StreamInfo,
};
pub use open::{OpenError, Opened, open, read_metadata};
pub use seal::{SealError, Sealed, seal};
