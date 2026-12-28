//! What Tripwarden keeps across restarts, in a folder that only the service can write.
//!
//! The store is one file, `store-<number>.log`, that is only appended to. Every line is one
//! operation and carries its length and a checksum, so an interrupted write is either wholly
//! there or not at all, and a damaged line costs that line only. When the operations appended
//! grow past 8 MiB, what is kept is written into the next file.
//!
//! Only an index is kept in memory: content is read from the disk when asked. An action entry
//! is on the disk when [`Store::record_action`] returns; the rest after [`Store::flush`].
//!
//! ```
//! # let dir = tempfile::tempdir().unwrap();
//! use tripwarden_core::Timestamp;
//! use tripwarden_store::Store;
//!
//! let (mut store, problems) = Store::open(dir.path(), Timestamp(0))?;
//! assert!(problems.is_empty());
//! store.raise_last_id(7)?;
//! store.flush()?;
//! drop(store);
//! assert_eq!(Store::open(dir.path(), Timestamp(0))?.0.last_id(), 7);
//! # Ok::<(), tripwarden_store::Error>(())
//! ```

#![forbid(unsafe_code)]

mod error;
mod file;
mod index;
mod line;
mod open;
mod record;
mod rewrite;
mod store;
mod types;

#[cfg(test)]
mod interruption;

pub use error::{Error, Limit, Problem};
pub use store::{MAX_FINDINGS, MAX_IGNORED, MAX_STEPS, MAX_UNDO_BYTES, RESERVED_FINDING, Store};
pub use types::{
    ActionEntry, Failure, FindingEntry, Ignored, Inventory, MovedFile, Outcome, Place, PlaceItems,
    Settings, State, StepEntry, StepEvent, StoredFinding, path_digest,
};
