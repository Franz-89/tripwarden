//! Known-malware data kept current: published lists of SHA-256 digests, turned into a compact
//! sorted index on disk which is consulted without loading it into memory, and the published YARA
//! rules.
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
//!
//! The YARA rules work the same way: [`current_rules`] gives the compiled file to load, and
//! [`RulesUpdater::update`], called from time to time, fetches the published package at most once a
//! day through a [`Fetch`] and hands its text to a [`Compile`]. The text is never written to disk.
//!
//! ```no_run
//! use std::io::Write;
//! use std::path::{Path, PathBuf};
//!
//! use tripwarden_core::Timestamp;
//! use tripwarden_intel::{
//!     Compile, CompileError, Compiled, DownloadError, Fetch, RulesUpdate, RulesUpdater,
//!     current_rules, is_allowed_address,
//! };
//!
//! struct Https;
//!
//! impl Fetch for Https {
//!     fn fetch(&mut self, url: &str, out: &mut dyn Write) -> Result<(), DownloadError> {
//!         // Follow every redirect only if `is_allowed_address` accepts it.
//!         assert!(is_allowed_address(url));
//! #       let _ = out;
//!         Ok(())
//!     }
//! }
//!
//! struct Scanner;
//!
//! impl Compile for Scanner {
//!     fn version(&self) -> String {
//!         "scanner 1.0, rules format 1".to_owned()
//!     }
//!
//!     fn compile(&mut self, rules: &str, target: &Path) -> Result<Compiled, CompileError> {
//!         // Give `rules` to the compiler on its standard input, never through a file.
//! #       let _ = (rules, target);
//!         Err(CompileError::Failed)
//!     }
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let folder = PathBuf::from("rules.invalid");
//! let now = Timestamp(1_800_000_000_000); // From the caller's clock.
//! let mut in_use = current_rules(&folder).ok().flatten().map(|rules| rules.path);
//! let update = RulesUpdater::new(folder).update(now, &mut Https, &mut Scanner)?;
//! if let RulesUpdate::Installed(rules) = update {
//!     in_use = Some(rules.path);
//! }
//! # let _ = in_use;
//! # Ok(())
//! # }
//! ```

mod directory;
mod hosts;
mod index;
mod list;
mod package;
mod rules;
mod rules_update;
mod update;

pub use hosts::{ALLOWED_HOSTS, is_allowed_address};
pub use index::{HashIndex, IndexError};
pub use list::{Built, ListError, build_index};
pub use package::PackageError;
pub use rules::{CurrentError, CurrentRules, current_rules};
pub use rules_update::{
    Compile, CompileError, Compiled, Fetch, RULES_URL, RulesError, RulesUpdate, RulesUpdater,
};
pub use update::{
    ApiKey, Download, DownloadError, InvalidKey, Latest, ListUrl, Update, UpdateError, Updater,
    open_latest, remove_old,
};
