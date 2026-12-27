//! Compares the content of a file with YARA rules, within fixed size and time limits.
//!
//! The content and the compiled rules are passed in by the caller: the analysis opens no file.

mod analysis;
mod protocol;
mod rules;

pub use analysis::{MAX_FILE_BYTES, MAX_SCAN_TIME, analyze, too_large};
pub use protocol::{End, Limits, serve};
pub use rules::{Compiled, LoadError, Rules, compile};
