//! Turns findings into text a person can read, without personal data.
//!
//! Event text is written by whoever wrote the program being explained: it is
//! cleaned of characters that can mislead the reader, then redacted.

#[allow(dead_code)]
mod clean;
#[allow(dead_code)]
mod redact;
