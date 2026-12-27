//! Messages between the Tripwarden service and the programs that talk to it.
//!
//! A message is a length on 4 little-endian bytes followed by that many bytes of JSON. Each side
//! starts a connection by declaring its protocol version: the client writes its greeting and then
//! reads, the service reads and then writes, also when the versions differ, so that both can tell
//! the user which two versions met.
//!
//! Everything here works on any [`std::io::Read`] and [`std::io::Write`]: opening the channel and
//! finding out who is on the other end belong to the caller. After any [`FrameError`] the
//! connection must be closed, because the start of the next message is unknown.
//!
//! ```
//! use tripwarden_protocol::{read_hello, write_hello};
//!
//! let mut sent = Vec::new();
//! write_hello(&mut sent)?;
//! read_hello(&mut sent.as_slice())?;
//! # Ok::<(), tripwarden_protocol::FrameError>(())
//! ```

#![forbid(unsafe_code)]

mod frame;

pub use frame::{
    FrameError, MAX_HELLO_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
    read_frame, read_hello, write_frame, write_hello,
};
