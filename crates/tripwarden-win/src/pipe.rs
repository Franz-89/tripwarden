//! The named pipe between the service and the programs that talk to it.
//!
//! The messages are those of [`tripwarden_protocol`]; this module opens the channel, finds out who
//! is on the other end and keeps one caller from holding up the others. Every wait on the pipe has
//! a time limit or can be interrupted.
//!
//! What stands between a caller and a change to the PC:
//! - the security descriptor of the pipe, which leaves out the network, anonymous callers,
//!   AppContainers and programs of low integrity, and lets users read and write but not create
//!   instances of the pipe;
//! - the role read from the caller's token, never from what it says;
//! - [`authorize`](tripwarden_protocol::authorize), before the handler sees a request.

mod client;
mod io;
mod security;
mod server;

pub use client::{Client, ClientError, Heard, Wake};
pub use server::{Handler, Leaving, Limits, NewsSender, Server};

/// The name of the pipe of the service.
pub const PIPE_NAME: &str = r"\\.\pipe\Tripwarden";

const LOCAL: &str = r"\\.\pipe\";

/// Read and write, without `FILE_APPEND_DATA`, which on a pipe is the right to create further
/// instances of it. `GENERIC_WRITE` includes it, so a client must ask for exactly this.
const CLIENT_ACCESS: u32 = 0x0012_019B;

/// The name as Windows takes it. Only a pipe of this PC is accepted: no other one can be reached
/// by mistake.
fn wide_name(name: &str) -> std::io::Result<Vec<u16>> {
    if !name
        .strip_prefix(LOCAL)
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('\0'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not the name of a local pipe",
        ));
    }
    Ok(name.encode_utf16().chain([0]).collect())
}
