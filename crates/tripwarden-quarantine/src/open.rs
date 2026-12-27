//! From a container back to what it holds.

use std::fmt;
use std::io::{self, Read, Write};

use chacha20::cipher::StreamCipher;
use sha2::Digest;
use tripwarden_core::Sha256;

use crate::format::{
    BLOCK, Invalid, Listing, MAGIC, MAX_METADATA_BYTES, Metadata, Stream, VERSION, cipher, fill,
};

/// Why a container was not read. Whatever reached the writer must then be discarded.
#[derive(Debug)]
pub enum OpenError {
    /// Reading the container failed.
    Container(io::Error),
    /// The magic number is not the one of a container.
    NotAContainer,
    /// A container of a version this program does not know.
    UnsupportedVersion(u32),
    /// The container ends before what it declares.
    Truncated,
    /// A declared length or the metadata is beyond what a container may hold.
    Invalid(Invalid),
    /// A check does not match the bytes before it.
    Damaged,
    /// The checks pass but the file does not have the digest the metadata gives.
    FileMismatch,
    /// Something follows the end of the container.
    TrailingData,
    /// Writing the restored file failed, for example because the disk is full.
    Destination(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Container(error) => write!(f, "cannot read the container: {error}"),
            Self::NotAContainer => f.write_str("not a quarantine container"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unknown container version {version}")
            }
            Self::Truncated => f.write_str("the container is incomplete"),
            Self::Invalid(reason) => write!(f, "invalid container: {reason}"),
            Self::Damaged => f.write_str("the container is damaged"),
            Self::FileMismatch => f.write_str("the restored file is not the quarantined one"),
            Self::TrailingData => f.write_str("the container is followed by other data"),
            Self::Destination(error) => write!(f, "cannot write the file: {error}"),
        }
    }
}

impl std::error::Error for OpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Container(error) | Self::Destination(error) => Some(error),
            Self::Invalid(reason) => Some(reason),
            _ => None,
        }
    }
}

/// The container being read and the digest of what has been read of it.
struct Input<R> {
    reader: R,
    check: sha2::Sha256,
}

impl<R: Read> Input<R> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), OpenError> {
        if fill(&mut self.reader, buf).map_err(OpenError::Container)? < buf.len() {
            return Err(OpenError::Truncated);
        }
        self.check.update(buf);
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], OpenError> {
        let mut bytes = [0; N];
        self.fill(&mut bytes)?;
        Ok(bytes)
    }

    /// Reads a stored check and compares it with everything read before it.
    fn verify(&mut self) -> Result<(), OpenError> {
        let expected: [u8; 32] = self.check.clone().finalize().into();
        if self.array()? != expected {
            return Err(OpenError::Damaged);
        }
        Ok(())
    }

    /// Reads everything before the content and returns it with the key, once the check over it
    /// has passed.
    fn beginning(&mut self) -> Result<(Listing, [u8; 32]), OpenError> {
        if self.array()? != MAGIC {
            return Err(OpenError::NotAContainer);
        }
        // Before anything else: another version may arrange the rest differently.
        let version = u32::from_le_bytes(self.array()?);
        if version != VERSION {
            return Err(OpenError::UnsupportedVersion(version));
        }
        let metadata_len = u32::from_le_bytes(self.array()?);
        let content_len = u64::from_le_bytes(self.array()?);
        let key = self.array()?;

        let metadata_len = usize::try_from(metadata_len)
            .ok()
            .filter(|&len| len <= MAX_METADATA_BYTES)
            .ok_or(OpenError::Invalid(Invalid::MetadataTooLong))?;
        // Grows with what actually arrives, not with what the header claims.
        let mut json = Vec::new();
        Read::by_ref(&mut self.reader)
            .take(metadata_len as u64)
            .read_to_end(&mut json)
            .map_err(OpenError::Container)?;
        if json.len() < metadata_len {
            return Err(OpenError::Truncated);
        }
        self.check.update(&json);
        self.verify()?;

        let listing: Listing =
            serde_json::from_slice(&json).map_err(|_| OpenError::Invalid(Invalid::Syntax))?;
        if listing.content_len().map_err(OpenError::Invalid)? != content_len {
            return Err(OpenError::Invalid(Invalid::ContentLength));
        }
        Ok((listing, key))
    }
}

/// Reads what a container holds, without reading its content.
///
/// Only the check over the beginning is verified: the content may still be damaged or missing.
pub fn read_metadata(reader: impl Read) -> Result<Listing, OpenError> {
    let mut input = Input {
        reader,
        check: sha2::Sha256::new(),
    };
    Ok(input.beginning()?.0)
}

/// What a container held, besides the file written to the writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub metadata: Metadata,
    pub streams: Vec<Stream>,
}

/// Restores a file: writes its content to `writer` and returns the rest.
///
/// The content is written while it is read, so it reaches `writer` before the container is known
/// to be good: only `Ok` says that the file is whole and identical. The caller writes to a
/// temporary file, gives it the real name after `Ok`, and deletes it after any error. The writer
/// is flushed, not synced.
pub fn open(reader: impl Read, mut writer: impl Write) -> Result<Opened, OpenError> {
    let mut input = Input {
        reader,
        check: sha2::Sha256::new(),
    };
    let (Listing { metadata, streams }, key) = input.beginning()?;

    let mut cipher = cipher(key);
    let mut file = sha2::Sha256::new();
    let mut block = vec![0; BLOCK];
    let mut left = metadata.size;
    while left > 0 {
        let want = usize::try_from(left).map_or(BLOCK, |left| left.min(BLOCK));
        let part = &mut block[..want];
        input.fill(part)?;
        cipher.apply_keystream(part);
        file.update(&*part);
        writer.write_all(part).map_err(OpenError::Destination)?;
        left -= want as u64;
    }

    // The lengths were checked against the limit on all streams together.
    let streams = streams
        .into_iter()
        .map(|info| {
            let length = usize::try_from(info.length)
                .map_err(|_| OpenError::Invalid(Invalid::StreamsTooLong))?;
            let mut content = vec![0; length];
            input.fill(&mut content)?;
            cipher.apply_keystream(&mut content);
            Ok(Stream {
                name: info.name,
                content,
            })
        })
        .collect::<Result<_, OpenError>>()?;

    input.verify()?;
    if fill(&mut input.reader, &mut [0]).map_err(OpenError::Container)? != 0 {
        return Err(OpenError::TrailingData);
    }
    if Sha256(file.finalize().into()) != metadata.sha256 {
        return Err(OpenError::FileMismatch);
    }
    writer.flush().map_err(OpenError::Destination)?;
    Ok(Opened { metadata, streams })
}
