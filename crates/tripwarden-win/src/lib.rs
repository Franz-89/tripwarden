// Reading the inventory needs Windows; parsing and comparing run everywhere.
#[cfg(windows)]
pub mod access;
#[cfg(windows)]
pub mod actions;
#[cfg(windows)]
pub mod analyzer;
pub mod autostart;
#[cfg(any(windows, test))]
mod changes;

// Parsing records and assembling script blocks run everywhere; reading Windows is inside.
pub mod defender;
#[cfg(any(windows, test))]
pub mod defender_scan;
#[cfg(windows)]
pub mod download;
pub mod event_log;
pub mod powershell;

// The join, path mapping, and process table are pure code, so their tests also run on other systems.
#[cfg(any(windows, test))]
mod collector;
#[cfg(any(windows, test))]
mod device_path;
#[cfg(any(windows, test))]
mod event;
#[cfg(any(windows, test))]
mod facts_worker;
#[cfg(any(windows, test))]
mod join;
#[cfg(windows)]
mod monitor;
#[cfg(any(windows, test))]
pub mod process_table;
#[cfg(any(windows, test))]
mod suspects;
#[cfg(any(windows, test))]
mod watch;
mod winpath;

#[cfg(windows)]
pub mod file_facts;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod process_trace;
#[cfg(windows)]
pub mod sandbox;
#[cfg(windows)]
pub mod secret_key;

/// Opens a file to read its content as the service may: only one on a disk of this PC, not
/// through a link at its end, and not one whose content is elsewhere. `None` otherwise.
#[cfg(windows)]
pub fn open_local_file(path: &tripwarden_core::WinPath) -> Option<std::fs::File> {
    winpath::open_local_file(path).ok()
}

#[cfg(windows)]
pub use changes::Baseline;
#[cfg(windows)]
pub use collector::{Collector, CollectorCounters, CollectorOptions, CollectorStats, SourceStatus};
#[cfg(windows)]
pub use facts_worker::FactsCounts;
#[cfg(windows)]
pub use file_facts::{RawFileFacts, RawSignature, file_facts, map_signature, to_file_facts};
#[cfg(windows)]
pub use process_table::{ProcessTable, snapshot_processes};
#[cfg(windows)]
pub use process_trace::{ProcessTrace, RawEvent, RawProcess, TraceError, TraceStats};
