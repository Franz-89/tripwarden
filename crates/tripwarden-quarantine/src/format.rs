//! What a container holds and the limits on it, shared by both directions.

use std::fmt;
use std::io::{self, Read};

use chacha20::ChaCha20;
use chacha20::cipher::KeyIvInit;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use tripwarden_core::{Sha256, Timestamp, WinPath};

pub(crate) const MAGIC: [u8; 8] = *b"TWQUAR\x1a\n";
pub(crate) const VERSION: u32 = 1;
/// Content is handled in blocks of this size, whatever the size of the file.
pub(crate) const BLOCK: usize = 64 * 1024;

/// Largest JSON metadata, stream names and permissions included.
pub const MAX_METADATA_BYTES: usize = 1 << 20;
/// Largest security descriptor.
pub const MAX_SECURITY_BYTES: usize = 64 * 1024;
/// Most alternate streams a file may have.
pub const MAX_STREAMS: usize = 1000;
/// Largest content of all alternate streams together.
pub const MAX_STREAMS_BYTES: usize = 1 << 20;
/// Largest file that can be quarantined.
pub const MAX_FILE_BYTES: u64 = 4 << 30;
/// NTFS limit on a stream name, in UTF-16 units.
const MAX_NAME_UNITS: usize = 255;

/// What is needed to know a quarantined file and to put it back as it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Where the file was. A lossy path is refused: it would not say where to restore.
    pub path: WinPath,
    /// Digest of the file, without its alternate streams.
    pub sha256: Sha256,
    pub size: u64,
    /// Times as Windows stores them, in 100 ns units since 1601, so that they are restored exactly.
    pub created: u64,
    pub modified: u64,
    pub accessed: u64,
    /// Windows file attributes.
    pub attributes: u32,
    /// Security descriptor, kept and given back without being read.
    #[serde(serialize_with = "to_hex", deserialize_with = "from_hex")]
    pub security: Vec<u8>,
    /// Id of the finding that led to the quarantine.
    pub finding: u64,
    pub quarantined_at: Timestamp,
}

/// An alternate data stream of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// The bare name, as in `file:name`: no colons and no path separators.
    pub name: String,
    pub content: Vec<u8>,
}

/// Name and length of an alternate stream; its content is encrypted with the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamInfo {
    pub name: String,
    pub length: u64,
}

/// The part of a container that can be read without the content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub metadata: Metadata,
    /// In the order their contents follow the file.
    pub streams: Vec<StreamInfo>,
}

impl Listing {
    /// Applies the limits and returns how many bytes of content the listing describes.
    pub(crate) fn content_len(&self) -> Result<u64, Invalid> {
        let metadata = &self.metadata;
        if metadata.path.lossy {
            return Err(Invalid::LossyPath);
        }
        if metadata.size > MAX_FILE_BYTES {
            return Err(Invalid::FileTooLarge);
        }
        if metadata.security.len() > MAX_SECURITY_BYTES {
            return Err(Invalid::SecurityTooLong);
        }
        if self.streams.len() > MAX_STREAMS {
            return Err(Invalid::TooManyStreams);
        }
        let mut streams = 0u64;
        for stream in &self.streams {
            let name = &stream.name;
            if name.is_empty()
                || name.encode_utf16().count() > MAX_NAME_UNITS
                || name.contains(['\\', '/', ':', '\0'])
            {
                return Err(Invalid::StreamName);
            }
            streams = streams
                .checked_add(stream.length)
                .filter(|&total| total <= MAX_STREAMS_BYTES as u64)
                .ok_or(Invalid::StreamsTooLong)?;
        }
        // Cannot overflow: both terms are within their limits.
        Ok(metadata.size + streams)
    }
}

/// Why metadata or a declared length cannot be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// The path lost characters when it was read, so it does not name the file.
    LossyPath,
    FileTooLarge,
    SecurityTooLong,
    TooManyStreams,
    StreamsTooLong,
    /// Empty, too long, or containing a character no stream name can have.
    StreamName,
    MetadataTooLong,
    /// The content length in the header is not the one the metadata describes.
    ContentLength,
    /// The metadata is not the expected JSON.
    Syntax,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LossyPath => "the path has lost characters",
            Self::FileTooLarge => "the file is too large",
            Self::SecurityTooLong => "the security descriptor is too long",
            Self::TooManyStreams => "too many alternate streams",
            Self::StreamsTooLong => "the alternate streams are too large",
            Self::StreamName => "an alternate stream has an impossible name",
            Self::MetadataTooLong => "the metadata is too long",
            Self::ContentLength => "the content length does not match the metadata",
            Self::Syntax => "the metadata cannot be understood",
        })
    }
}

impl std::error::Error for Invalid {}

/// The keystream of one container. The nonce is fixed because each key encrypts one container.
pub(crate) fn cipher(key: [u8; 32]) -> ChaCha20 {
    ChaCha20::new(&key.into(), &[0; 12].into())
}

/// Reads until `buf` is full or the reader ends, and returns how much was read.
pub(crate) fn fill(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn to_hex<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let text: String = bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|nibble| char::from(DIGITS[usize::from(nibble)]))
        .collect();
    serializer.serialize_str(&text)
}

fn from_hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let text = String::deserialize(deserializer)?;
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let digit = |byte: u8| char::from(byte).to_digit(16);
    pairs
        .iter()
        .map(|&[high, low]| u8::try_from(digit(high)? * 16 + digit(low)?).ok())
        .collect::<Option<Vec<u8>>>()
        .filter(|_| rest.is_empty())
        .ok_or_else(|| de::Error::custom("expected pairs of hexadecimal digits"))
}
