//! Messages between the Tripwarden service and the programs that talk to it.
//!
//! A message is a length on 4 little-endian bytes followed by that many bytes of JSON. Each side
//! starts a connection by declaring its protocol version: the client writes its greeting and then
//! reads, the service reads and then writes, also when the versions differ, so that both can tell
//! the user which two versions met.
//!
//! A client sends [`Call`]s of at most [`MAX_REQUEST_BYTES`]; the service sends
//! [`ServerMessage`]s of at most [`MAX_RESPONSE_BYTES`], and checks every request with
//! [`authorize`].
//!
//! Everything here works on any [`std::io::Read`] and [`std::io::Write`]: opening the channel and
//! finding out who is on the other end belong to the caller. After any [`FrameError`] the
//! connection must be closed, because the start of the next message is unknown.
//!
//! ```
//! use tripwarden_protocol::{
//!     Call, Caller, MAX_REQUEST_BYTES, Request, authorize, read_frame, write_frame,
//! };
//!
//! let mut sent = Vec::new();
//! let call = Call { id: 1, request: Request::StopProtection };
//! write_frame(&mut sent, &call, MAX_REQUEST_BYTES)?;
//!
//! let received: Call = read_frame(&mut sent.as_slice(), MAX_REQUEST_BYTES)?.unwrap();
//! assert!(authorize(&received.request, Caller::User).is_err());
//! # Ok::<(), tripwarden_protocol::FrameError>(())
//! ```

#![forbid(unsafe_code)]

mod frame;
mod request;
mod response;
mod view;

pub use frame::{
    FrameError, MAX_HELLO_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, PROTOCOL_VERSION,
    read_frame, read_hello, write_frame, write_hello,
};
pub use request::{
    Call, Caller, IgnoreTarget, PageLimit, Refused, Request, Setting, UserId, Who, authorize,
};
pub use response::{ClosingReason, ErrorCode, News, Page, Response, ServerMessage};
pub use view::{
    CheckOutcome, CheckResult, Failure, FindingSummary, FindingView, IgnoredItem, NotExamined,
    Outcome, Part, QuarantinedItem, Run, ScanReport, Settings, Starter, State, Status, Step,
    StoppedBy, UndoResult,
};
