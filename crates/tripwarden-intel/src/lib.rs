//! Known-malware hash lists: a published list of SHA-256 digests is turned into a compact sorted
//! index on disk, which is then consulted without loading it into memory.

mod index;
mod list;

pub use index::{HashIndex, IndexError};
pub use list::{Built, ListError, build_index};
