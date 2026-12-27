//! The core of the Tripwarden service: what the rules find is saved, compared with what is
//! already known and told to the user.
//!
//! [`Core`] is used by one thread. It never touches the system: what must be done outside comes
//! back as a list of [`Output`].
//!
//! ```
//! use tripwarden_core::{Event, EventKind, ExclusionKind, Change, Timestamp};
//! use tripwarden_rules::SystemFolders;
//! use tripwarden_service::{Core, CoreConfig, Output};
//!
//! # let dir = tempfile::tempdir().unwrap();
//! let config = CoreConfig {
//!     dir: dir.path().to_owned(),
//!     folders: SystemFolders::default(),
//!     separators: Vec::new(),
//! };
//! let now = Timestamp(1_800_000_000_000);
//! let (mut core, _settings) = Core::open(config, now)?;
//! let event = Event {
//!     at: now,
//!     kind: EventKind::DefenderExclusion {
//!         change: Change::Added,
//!         kind: ExclusionKind::Path,
//!         value: r"C:\".into(),
//!         suspects: Vec::new(),
//!     },
//! };
//! let outputs = core.observe(&event, now);
//! assert!(outputs.iter().any(|output| matches!(output, Output::Notify { .. })));
//! assert!(core.close(now));
//! # Ok::<(), tripwarden_service::OpenError>(())
//! ```

#![forbid(unsafe_code)]

mod analysis;
mod archive;
mod clock;
mod core;
mod findings;
mod inventory;
mod notify;

pub use core::{CheckProgress, Core, CoreConfig, OpenError, Output};

#[cfg(test)]
mod tests;
