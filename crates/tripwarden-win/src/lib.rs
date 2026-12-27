// The join and path mapping are pure code, so their tests also run on other systems.
#[cfg(any(windows, test))]
mod device_path;
#[cfg(any(windows, test))]
mod event;
#[cfg(any(windows, test))]
mod join;

#[cfg(windows)]
pub mod file_facts;
#[cfg(windows)]
pub mod process_trace;

#[cfg(windows)]
pub use file_facts::{RawFileFacts, file_facts};
#[cfg(windows)]
pub use process_trace::{ProcessTrace, RawEvent, RawProcess, TraceError, TraceStats};
