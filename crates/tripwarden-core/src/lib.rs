//! Shared portable types and event log format for Tripwarden.

pub mod action;
mod date;
pub mod event;
pub mod file;
pub mod finding;
pub mod log;
pub mod places;

pub use action::{Action, IgnoreEntry, IgnoreScope};
pub use event::{
    AutostartEntry, AutostartKind, Change, Event, EventKind, ExclusionKind, ProcessKey, Timestamp,
    WinPath,
};
pub use file::{
    AnalysisOutcome, FileAnalysis, FileFacts, HashLookup, KnownMalware, MalwareSource, Sha256,
    Signature, Unexamined, YaraMatch,
};
pub use finding::{Clue, Engine, Finding, Level, Program, RuleId, Subject, Weight};
pub use log::{FORMAT_VERSION, LogError, MAX_LINE_BYTES, read_events, write_event, write_header};
pub use places::{
    Browser, BrowserExtension, BrowserShortcut, ExtensionSource, HostsEntry, ProxyKind,
    ProxySetting, UserScope,
};
