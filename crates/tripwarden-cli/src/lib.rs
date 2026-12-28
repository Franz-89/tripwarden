//! The command line of Tripwarden, as far as it does not depend on Windows: the arguments of the
//! commands that talk to the service, the JSON that scripts read and the codes they end with.
//!
//! The JSON is not the one of the pipe: the types here are written by hand, so that a change of
//! the protocol, or a new field of a finding, reaches scripts only when it is decided here.
//!
//! The caller gives the connection ([`Link`]), the clock, the files ([`Tree`]) and where to
//! write.
//!
//! ```
//! use tripwarden_cli::{Parsed, Task, parse};
//!
//! let args = ["status", "--json"].map(std::ffi::OsString::from);
//! let Ok(Parsed::Run(invocation)) = parse(&args) else {
//!     panic!("a command");
//! };
//! assert_eq!(invocation.task, Task::Status);
//! assert!(invocation.json);
//! ```

#![forbid(unsafe_code)]

mod args;
mod ascii;
mod exit;
mod help;
mod link;
mod output;
mod paths;
mod run;
mod scan;
mod text;
mod tree;
mod watch;

pub use args::{
    Approval, Choice, FailOn, Invocation, Parsed, Scan, Task, UsageError, Watch, handles, parse,
};
pub use exit::{Exit, Failure, check_exit};
pub use help::write_help;
pub use link::{Clock, Link, LinkError, SystemClock};
pub use run::{Around, FORMAT, Followed, follow, run, write_usage_error};
pub use text::{
    COMMAND_CHARS, NAME_CHARS, command_lines, failure_words, finding_line, sentence, shown,
};
pub use tree::{Entries, Entry, NodeKind, StdTree, Tree};
