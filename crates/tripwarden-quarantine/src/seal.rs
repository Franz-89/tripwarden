//! From a file to its container.

use std::fmt;
use std::io::{self, Read, Write};

use chacha20::cipher::StreamCipher;
use sha2::Digest;
use tripwarden_core::Sha256;

use crate::format::{
    BLOCK, Invalid, Listing, MAGIC, MAX_METADATA_BYTES, Metadata, Stream, StreamInfo, VERSION,
    cipher, fill,
};

/// Why a container was not written. Whatever reached the writer must then be deleted.
#[derive(Debug)]
pub enum SealError {
    /// The metadata or the streams cannot be stored; nothing was written.
    Invalid(Invalid),
    /// Reading the file failed.
    Source(io::Error),
    /// The file is not the one the metadata describes: its length or its digest differs.
    Changed,
    /// Writing the container failed, for example because the disk is full.
    Destination(io::Error),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "cannot quarantine: {reason}"),
            Self::Source(error) => write!(f, "cannot read the file: {error}"),
            Self::Changed => f.write_str("the file changed"),
            Self::Destination(error) => write!(f, "cannot write the container: {error}"),
        }
    }
}

impl std::error::Error for SealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(reason) => Some(reason),
            Self::Source(error) | Self::Destination(error) => Some(error),
            Self::Changed => None,
        }
    }
}

/// A container that was written whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    pub container_bytes: u64,
}

/// The container being written and the digest of what it holds so far.
struct Output<W> {
    writer: W,
    check: sha2::Sha256,
    written: u64,
}

impl<W: Write> Output<W> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), SealError> {
        self.writer
            .write_all(bytes)
            .map_err(SealError::Destination)?;
        self.check.update(bytes);
        self.written += bytes.len() as u64;
        Ok(())
    }

    /// Writes the digest of everything written before it.
    fn put_check(&mut self) -> Result<(), SealError> {
        let check = self.check.clone().finalize();
        self.put(&check)
    }
}

/// Writes the container of a file and of its alternate streams.
///
/// `reader` must give exactly the `metadata.size` bytes with the digest `metadata.sha256`;
/// anything else means the file changed since it was described. `key` is 32 new random bytes: it
/// is stored in the container and only makes the content inert.
///
/// The writer is flushed, not synced: the caller makes the container durable before it removes
/// the original.
pub fn seal(
    mut reader: impl Read,
    metadata: &Metadata,
    streams: &[Stream],
    key: [u8; 32],
    writer: impl Write,
) -> Result<Sealed, SealError> {
    let listing = Listing {
        metadata: metadata.clone(),
        streams: streams
            .iter()
            .map(|stream| StreamInfo {
                name: stream.name.clone(),
                length: stream.content.len() as u64,
            })
            .collect(),
    };
    let content_len = listing.content_len().map_err(SealError::Invalid)?;
    // Serializing these types cannot fail, so the only refusal here is the length.
    let (json, json_len) = serde_json::to_vec(&listing)
        .ok()
        .filter(|json| json.len() <= MAX_METADATA_BYTES)
        .and_then(|json| u32::try_from(json.len()).ok().map(|len| (json, len)))
        .ok_or(SealError::Invalid(Invalid::MetadataTooLong))?;

    let mut out = Output {
        writer,
        check: sha2::Sha256::new(),
        written: 0,
    };
    out.put(&MAGIC)?;
    out.put(&VERSION.to_le_bytes())?;
    out.put(&json_len.to_le_bytes())?;
    out.put(&content_len.to_le_bytes())?;
    out.put(&key)?;
    out.put(&json)?;
    out.put_check()?;

    let mut cipher = cipher(key);
    let mut file = sha2::Sha256::new();
    let mut block = vec![0; BLOCK];
    let mut left = metadata.size;
    while left > 0 {
        let want = usize::try_from(left).map_or(BLOCK, |left| left.min(BLOCK));
        let part = &mut block[..want];
        if fill(&mut reader, part).map_err(SealError::Source)? < want {
            return Err(SealError::Changed);
        }
        file.update(&*part);
        cipher.apply_keystream(part);
        out.put(part)?;
        left -= want as u64;
    }
    let grew = fill(&mut reader, &mut [0]).map_err(SealError::Source)? != 0;
    if grew || Sha256(file.finalize().into()) != metadata.sha256 {
        return Err(SealError::Changed);
    }

    for stream in streams {
        for chunk in stream.content.chunks(BLOCK) {
            let part = &mut block[..chunk.len()];
            part.copy_from_slice(chunk);
            cipher.apply_keystream(part);
            out.put(part)?;
        }
    }
    out.put_check()?;
    out.writer.flush().map_err(SealError::Destination)?;
    Ok(Sealed {
        container_bytes: out.written,
    })
}
