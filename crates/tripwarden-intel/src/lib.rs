//! Known-malware hash lists: a published list of SHA-256 digests is turned into a compact sorted
//! index on disk, which is then consulted without loading it into memory.
//!
//! At startup [`open_latest`] gives the index to use; from time to time [`Updater::update`] is
//! called, which downloads at most once a day through a [`Download`] supplied by the caller.
//!
//! ```no_run
//! use std::io::Write;
//! use std::path::PathBuf;
//!
//! use tripwarden_core::Timestamp;
//! use tripwarden_intel::{
//!     ApiKey, Download, DownloadError, ListUrl, Update, Updater, open_latest, remove_old,
//! };
//!
//! struct Http;
//!
//! impl Download for Http {
//!     fn download(&mut self, url: &ListUrl, out: &mut dyn Write) -> Result<(), DownloadError> {
//!         // Fetch `url.expose()`, which is a secret, and copy the body to `out`.
//! #       let _ = (url, out);
//!         Ok(())
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let folder = PathBuf::from("lists.invalid");
//! let mut index = open_latest(&folder)?.index;
//! let key = ApiKey::new("the-users-own-key")?;
//! let now = Timestamp(1_800_000_000_000); // From the caller's clock.
//!
//! let mut updater = Updater::new(folder.clone());
//! let update = updater.update(now, Some(&key), index.as_ref(), &mut Http)?;
//! if let Update::Installed { index: new, .. } = update {
//!     remove_old(&folder, &new)?;
//!     index = Some(new);
//! }
//! # let _ = index;
//! # Ok(())
//! # }
//! ```

mod directory;
mod index;
mod list;
mod update;

pub use index::{HashIndex, IndexError};
pub use list::{Built, ListError, build_index};
pub use update::{
    ApiKey, Download, DownloadError, InvalidKey, Latest, ListUrl, Update, UpdateError, Updater,
    open_latest, remove_old,
};
