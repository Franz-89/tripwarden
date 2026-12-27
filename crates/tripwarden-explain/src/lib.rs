//! Turns findings into text a person can read, without personal data.
//!
//! Event text is written by whoever wrote the program being explained: it is
//! cleaned of characters that can mislead the reader, then redacted.

mod clean;
mod explain;
mod redact;
mod texts;

pub use explain::{ActionText, Context, Explanation, Language, Line, Moment, Section, explain};
