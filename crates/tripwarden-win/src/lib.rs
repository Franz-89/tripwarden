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
#[cfg(any(windows, test))]
mod check;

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
mod digest;
#[cfg(any(windows, test))]
mod event;
#[cfg(any(windows, test))]
mod facts_worker;
#[cfg(any(windows, test))]
mod join;
#[cfg(windows)]
mod monitor;
#[cfg(any(windows, test))]
mod places;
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
pub mod install;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
pub mod process_trace;
#[cfg(windows)]
pub mod rules_compiler;
#[cfg(windows)]
pub mod sandbox;
#[cfg(windows)]
pub mod secret_key;

/// Held while a program is created, never while it runs. The sandbox makes its pipes inheritable
/// for a moment, and a program created meanwhile without a list of handles would inherit them.
///
/// Public for the tests, which start programs next to the sandbox.
#[doc(hidden)]
#[cfg(windows)]
pub fn starting_programs() -> std::sync::MutexGuard<'static, ()> {
    static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    // It guards no data: a panic while it was held leaves nothing half done.
    STARTING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(windows)]
pub use changes::Baseline;
#[cfg(windows)]
pub use check::{CheckCounts, CheckEnd, CheckReport};
#[cfg(windows)]
pub use collector::{Collector, CollectorCounters, CollectorOptions, CollectorStats, SourceStatus};
#[cfg(windows)]
pub use facts_worker::FactsCounts;
#[cfg(windows)]
pub use file_facts::real_path_of;
#[cfg(windows)]
pub use file_facts::{RawFileFacts, RawSignature, file_facts, map_signature, to_file_facts};
#[cfg(windows)]
pub use places::Place;
#[cfg(windows)]
pub use process_table::{ProcessTable, snapshot_processes};
#[cfg(windows)]
pub use process_trace::{
    ProcessTrace, RawEvent, RawProcess, TraceError, TraceStats, stop_orphaned_sessions,
};
#[cfg(windows)]
pub use winpath::is_local;
