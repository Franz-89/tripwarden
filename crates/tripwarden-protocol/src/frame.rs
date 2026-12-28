//! One message on the wire, and the greeting that opens a connection.

use std::fmt;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Longest greeting, not counting the four bytes of its length.
pub const MAX_HELLO_BYTES: usize = 4 * 1024;
/// Longest message a client may send to the service, not counting its length.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Longest message the service may send, not counting its length.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Raised whenever a message changes in a way the other side might not understand.
pub const PROTOCOL_VERSION: u32 = 11;

/// Why a message could not be sent or received. None of them carries bytes sent by the peer.
#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    /// The connection ended before the greeting.
    Closed,
    /// The connection ended in the middle of a message.
    Truncated,
    /// A length of zero was announced.
    Empty,
    /// The message is over the limit for its kind. When writing, nothing has been sent.
    TooLarge,
    /// The content is not the expected JSON.
    Invalid,
    /// The two sides speak different versions.
    Version {
        ours: u32,
        theirs: u32,
    },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "connection failed: {error}"),
            Self::Closed => f.write_str("connection closed before the greeting"),
            Self::Truncated => f.write_str("connection closed in the middle of a message"),
            Self::Empty => f.write_str("empty message"),
            Self::TooLarge => f.write_str("message over the size limit"),
            Self::Invalid => f.write_str("message content not understood"),
            Self::Version { ours, theirs } => {
                write!(
                    f,
                    "protocol version {theirs} on the other side, {ours} here"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A message being prepared: refuses to grow past its limit, so that an oversized one costs no
/// more memory than the limit and none of it is ever sent.
struct Prepared {
    bytes: Vec<u8>,
    end: usize,
    full: bool,
}

impl Write for Prepared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.end - self.bytes.len() {
            self.full = true;
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Sends one message of at most `limit` bytes and flushes it.
pub fn write_frame<T: Serialize>(
    writer: &mut impl Write,
    message: &T,
    limit: usize,
) -> Result<(), FrameError> {
    // The first four bytes are kept for the length, so that everything leaves in one write.
    let mut prepared = Prepared {
        bytes: vec![0; 4],
        end: limit.saturating_add(4),
        full: false,
    };
    if serde_json::to_writer(&mut prepared, message).is_err() {
        return Err(if prepared.full {
            FrameError::TooLarge
        } else {
            FrameError::Invalid
        });
    }
    let mut bytes = prepared.bytes;
    let length = u32::try_from(bytes.len() - 4).map_err(|_| FrameError::TooLarge)?;
    bytes[..4].copy_from_slice(&length.to_le_bytes());
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Receives one message of at most `limit` bytes; `None` when the connection ended between two
/// messages.
pub fn read_frame<T: DeserializeOwned>(
    reader: &mut impl Read,
    limit: usize,
) -> Result<Option<T>, FrameError> {
    let mut length = [0; 4];
    let mut filled = 0;
    while filled < length.len() {
        match read_some(reader, &mut length[filled..])? {
            0 if filled == 0 => return Ok(None),
            0 => return Err(FrameError::Truncated),
            n => filled += n,
        }
    }
    let length = usize::try_from(u32::from_le_bytes(length)).map_err(|_| FrameError::TooLarge)?;
    if length == 0 {
        return Err(FrameError::Empty);
    }
    if length > limit {
        return Err(FrameError::TooLarge);
    }
    // The announced length is not trusted with an allocation: the body grows as bytes arrive.
    let mut body = Vec::new();
    let mut chunk = [0; 8 * 1024];
    while body.len() < length {
        let wanted = chunk.len().min(length - body.len());
        match read_some(reader, &mut chunk[..wanted])? {
            0 => return Err(FrameError::Truncated),
            n => body.extend_from_slice(&chunk[..n]),
        }
    }
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|_| FrameError::Invalid)
}

fn read_some(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// The greeting keeps this form in every version. Unknown fields are accepted here, and only
/// here, so that a newer program is still told apart by its number.
#[derive(Serialize, Deserialize)]
struct Hello {
    version: u32,
}

/// Declares the version of this side.
pub fn write_hello(writer: &mut impl Write) -> Result<(), FrameError> {
    let hello = Hello {
        version: PROTOCOL_VERSION,
    };
    write_frame(writer, &hello, MAX_HELLO_BYTES)
}

/// Reads the greeting of the other side and checks that it speaks the same version.
pub fn read_hello(reader: &mut impl Read) -> Result<(), FrameError> {
    let hello: Hello = read_frame(reader, MAX_HELLO_BYTES)?.ok_or(FrameError::Closed)?;
    if hello.version != PROTOCOL_VERSION {
        return Err(FrameError::Version {
            ours: PROTOCOL_VERSION,
            theirs: hello.version,
        });
    }
    Ok(())
}
