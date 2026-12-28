//! Keeping the index current: when to download the list, with which key, and whether to accept
//! what arrived.
//!
//! The download itself is done by the caller through [`Download`]. The user's key is part of the
//! address, so neither is ever printed, stored or carried by an error.
//!
//! The site allows each key a few full downloads a day, interrupted ones included. The next
//! permitted time is therefore kept in the folder: a day after a download that received data, an
//! hour after a failure without data, and as long as the site asks, within 48 hours, after it
//! refuses for too many requests. It is set to an hour ahead before a download starts, so that a
//! program that stops midway tries again after an hour, which stays within the daily allowance.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use tripwarden_core::Timestamp;

use crate::index::{HashIndex, IndexError};
use crate::list::{ListError, prepare_index};

/// Largest accepted download.
const MAX_DOWNLOAD_BYTES: u64 = 256 << 20;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// Longest wait ever recorded. A time further ahead means that the clock was moved back.
const MAX_WAIT: i64 = 48 * HOUR;
/// File holding the time of the next permitted download, and the name it is written under first.
const SCHEDULE: &str = "malware-update.txt";
const SCHEDULE_PROVISIONAL: &str = "malware-update.tmp";
/// Far more than a number of milliseconds takes.
const MAX_SCHEDULE_BYTES: u64 = 64;

/// The user's key for the download site.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Takes 1 to 128 ASCII letters, digits, `-` or `_`, ignoring surrounding whitespace: the key
    /// goes into the path of an address.
    pub fn new(key: &str) -> Result<Self, InvalidKey> {
        let key = key.trim();
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
        if (1..=128).contains(&key.len()) && key.bytes().all(allowed) {
            Ok(Self(key.to_owned()))
        } else {
            Err(InvalidKey)
        }
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(…)")
    }
}

/// The text is not a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidKey;

impl fmt::Display for InvalidKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key is 1 to 128 letters, digits, '-' or '_'")
    }
}

impl std::error::Error for InvalidKey {}

/// The address of the list, which contains the user's key.
pub struct ListUrl(String);

impl ListUrl {
    fn new(key: &ApiKey) -> Self {
        Self(format!(
            "https://mb-api.abuse.ch/v2/files/exports/{}/sha256_full.txt.zip",
            key.0
        ))
    }

    /// The address itself. It is a secret: give it to the HTTP client and nowhere else, neither
    /// logs nor error messages.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ListUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ListUrl(…)")
    }
}

/// Fetches the list over the network.
pub trait Download {
    /// Writes the body of the answer to `out` as it arrives. A failed write is returned as
    /// [`DownloadError::Write`].
    fn download(&mut self, url: &ListUrl, out: &mut dyn Write) -> Result<(), DownloadError>;
}

/// Why a download failed. It deliberately has no room for text: HTTP libraries put the address,
/// and with it the key, into their messages.
#[derive(Debug)]
pub enum DownloadError {
    /// HTTP 401 or 403: the key is not accepted.
    Rejected,
    /// HTTP 429.
    RateLimited {
        /// The `Retry-After` header.
        retry_after_seconds: Option<u64>,
    },
    /// Any other unsuccessful HTTP status.
    Status(u16),
    /// No complete answer.
    Network(io::ErrorKind),
    /// Writing to `out` failed.
    Write(io::Error),
}

/// The outcome of a successful [`Updater::update`].
#[derive(Debug)]
pub enum Update {
    /// Too early to download again.
    NotDue { next: Timestamp },
    /// A new index replaces the current one.
    Installed {
        index: HashIndex,
        /// Invalid lines left out.
        skipped: u64,
        /// Repeated hashes left out.
        duplicates: u64,
    },
}

/// Why there is no new index. The current one stays usable.
#[derive(Debug)]
pub enum UpdateError {
    MissingKey,
    KeyRejected,
    /// The site refuses until `next`.
    RateLimited {
        next: Timestamp,
    },
    /// Any other unsuccessful HTTP status.
    Status(u16),
    /// No complete answer.
    Network(io::ErrorKind),
    /// The download exceeds 256 MiB.
    TooLarge,
    /// What arrived is not a usable list.
    List(ListError),
    /// Less than half as many hashes as the current index.
    MuchSmaller {
        previous: u64,
        found: u64,
    },
    Io(io::Error),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey => f.write_str("no key for the hash list"),
            Self::KeyRejected => f.write_str("the key for the hash list is not accepted"),
            Self::RateLimited { .. } => f.write_str("too many downloads of the hash list"),
            Self::Status(status) => write!(f, "the hash list site answered with status {status}"),
            Self::Network(kind) => write!(f, "cannot download the hash list: {kind}"),
            Self::TooLarge => f.write_str("the downloaded hash list is too large"),
            Self::List(error) => error.fmt(f),
            Self::MuchSmaller { previous, found } => write!(
                f,
                "the new hash list is suspiciously small: {found} hashes, {previous} before"
            ),
            Self::Io(error) => write!(f, "cannot update the hash list: {error}"),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::List(error) => error.source(),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for UpdateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Updates the index in one folder. Only one update of a folder may run at a time.
#[derive(Debug)]
pub struct Updater {
    folder: PathBuf,
    /// The last key the site refused, which is not sent again.
    rejected: Option<ApiKey>,
}

impl Updater {
    pub fn new(folder: PathBuf) -> Self {
        Self {
            folder,
            rejected: None,
        }
    }

    /// Downloads the list and builds a new index, if it is time to.
    ///
    /// `current` is the index in use: a list with less than half as many hashes is refused. The
    /// folder is created if it is missing.
    pub fn update(
        &mut self,
        now: Timestamp,
        key: Option<&ApiKey>,
        current: Option<&HashIndex>,
        source: &mut dyn Download,
    ) -> Result<Update, UpdateError> {
        let key = key.ok_or(UpdateError::MissingKey)?;
        if self.rejected.as_ref() == Some(key) {
            return Err(UpdateError::KeyRejected);
        }
        fs::create_dir_all(&self.folder)?;
        if let Some(next) = self.scheduled()
            && next > now.0
            && next <= now.0.saturating_add(MAX_WAIT)
        {
            return Ok(Update::NotDue {
                next: Timestamp(next),
            });
        }
        // Without a record of this attempt, nothing would stop the next one: do not download.
        self.schedule(now.0.saturating_add(HOUR))?;

        static DOWNLOADS: AtomicU32 = AtomicU32::new(0);
        let download = Temporary(self.folder.join(format!(
            "malware-download-{}-{}.tmp",
            std::process::id(),
            DOWNLOADS.fetch_add(1, Ordering::Relaxed)
        )));
        let mut sink = Sink::new(File::create(&download.0)?, MAX_DOWNLOAD_BYTES);
        let answer = source.download(&ListUrl::new(key), &mut sink);
        let (received, too_large, write_error) = (sink.received, sink.too_large, sink.error.take());
        drop(sink);

        let after_data = if received > 0 { DAY } else { HOUR };
        let (wait, failure) = match answer {
            Err(DownloadError::Rejected) => {
                self.rejected = Some(key.clone());
                (0, Some(UpdateError::KeyRejected))
            }
            Err(DownloadError::RateLimited {
                retry_after_seconds,
            }) => {
                let seconds = retry_after_seconds.unwrap_or(0).clamp(3600, 48 * 3600);
                let wait = seconds as i64 * 1000;
                let next = Timestamp(now.0.saturating_add(wait));
                (wait, Some(UpdateError::RateLimited { next }))
            }
            // What the sink saw is more reliable than what the caller made of it.
            _ if too_large => (after_data, Some(UpdateError::TooLarge)),
            answer => {
                let failure = match (write_error, answer) {
                    (Some(error), _) => Some(UpdateError::Io(error)),
                    // Only the kind is kept: the caller's message could hold the address.
                    (None, Err(DownloadError::Write(error))) => {
                        Some(UpdateError::Io(error.kind().into()))
                    }
                    (None, Err(DownloadError::Status(status))) => Some(UpdateError::Status(status)),
                    (None, Err(DownloadError::Network(kind))) => Some(UpdateError::Network(kind)),
                    (None, _) => None,
                };
                (after_data, failure)
            }
        };
        let next = now.0.saturating_add(wait);
        // If this cannot be written, the time recorded before the download remains.
        if let Some(failure) = failure {
            drop(download); // Frees its space first, in case the disk is full.
            let _ = self.schedule(next);
            return Err(failure);
        }
        let _ = self.schedule(next);
        self.install(now, current, &download.0)
    }

    fn install(
        &self,
        now: Timestamp,
        current: Option<&HashIndex>,
        download: &Path,
    ) -> Result<Update, UpdateError> {
        // The newest name wins at the next start, even if the clock has been moved back since the
        // current index was made.
        let created = current.map_or(now, |index| {
            now.max(Timestamp(index.created().0.saturating_add(1)))
        });
        let prepared = prepare_index(File::open(download)?, &self.folder, created).map_err(
            |error| match error {
                ListError::Io(error) => UpdateError::Io(error),
                other => UpdateError::List(other),
            },
        )?;
        // Judged before it has a final name: once it has one, a stop at any moment would leave it
        // as the index chosen at the next start.
        if let Some(previous) = current.map(HashIndex::len)
            && prepared.count.saturating_mul(2) < previous
        {
            return Err(UpdateError::MuchSmaller {
                previous,
                found: prepared.count,
            });
        }
        let built = prepared.publish(&self.folder, created)?;
        let index = HashIndex::open(&built.path).map_err(|error| match error {
            IndexError::Io(error) => error,
            other => io::Error::other(other),
        })?;
        Ok(Update::Installed {
            index,
            skipped: built.skipped,
            duplicates: built.duplicates,
        })
    }

    /// The recorded time of the next permitted download. A missing or damaged record is none.
    fn scheduled(&self) -> Option<i64> {
        let mut text = String::new();
        // One byte more than the limit tells a record that is too long from one that just fits.
        File::open(self.folder.join(SCHEDULE))
            .ok()?
            .take(MAX_SCHEDULE_BYTES + 1)
            .read_to_string(&mut text)
            .ok()?;
        if text.len() as u64 > MAX_SCHEDULE_BYTES {
            return None;
        }
        text.trim().parse().ok()
    }

    fn schedule(&self, next: i64) -> io::Result<()> {
        let provisional = self.folder.join(SCHEDULE_PROVISIONAL);
        let mut file = File::create(&provisional)?;
        write!(file, "{next}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(provisional, self.folder.join(SCHEDULE))
    }
}

/// A file removed on drop.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        // Nothing can be done on failure; `remove_old` takes care of it later.
        let _ = fs::remove_file(&self.0);
    }
}

/// What the download is written to: it counts, limits, and remembers the first failure.
pub(crate) struct Sink<W> {
    pub(crate) out: W,
    limit: u64,
    pub(crate) received: u64,
    pub(crate) too_large: bool,
    error: Option<io::Error>,
}

impl<W> Sink<W> {
    pub(crate) fn new(out: W, limit: u64) -> Self {
        Self {
            out,
            limit,
            received: 0,
            too_large: false,
            error: None,
        }
    }

    fn remember(&mut self, result: io::Result<()>) -> io::Result<()> {
        result.map_err(|error| {
            let kind = error.kind();
            self.error.get_or_insert(error);
            kind.into()
        })
    }
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.received = self.received.saturating_add(buffer.len() as u64);
        if self.received > self.limit {
            self.too_large = true;
        }
        if self.too_large {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        // All or nothing, so that no failure can be lost in a retry of the rest.
        let result = self.out.write_all(buffer);
        self.remember(result)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let result = self.out.flush();
        self.remember(result)
    }
}

/// The outcome of [`open_latest`].
#[derive(Debug)]
pub struct Latest {
    /// The newest index that opens.
    pub index: Option<HashIndex>,
    /// Newer files that do not, newest first.
    pub rejected: Vec<(PathBuf, IndexError)>,
}

/// Opens the newest valid index in `folder`. A missing folder holds none.
pub fn open_latest(folder: &Path) -> io::Result<Latest> {
    let mut names = file_names(folder)?;
    names.retain(|name| is_index_name(name));
    names.sort_unstable();
    let mut rejected = Vec::new();
    let mut index = None;
    for name in names.iter().rev() {
        let path = folder.join(name);
        match HashIndex::open(&path) {
            Ok(opened) => {
                index = Some(opened);
                break;
            }
            Err(error) => rejected.push((path, error)),
        }
    }
    Ok(Latest { index, rejected })
}

/// Deletes the indexes older than `keep` and the temporary files left by an update that was
/// stopped, and returns how many files are gone. A file that cannot be deleted, for instance
/// because it is in use, is left for the next time.
///
/// Must not run while an update of the same folder is in progress.
pub fn remove_old(folder: &Path, keep: &HashIndex) -> io::Result<usize> {
    let keep = keep
        .path()
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|name| is_index_name(name));
    let mut removed = 0;
    for name in file_names(folder)? {
        let old = is_index_name(&name) && keep.is_some_and(|keep| name.as_str() < keep);
        if (old || is_temporary_name(&name)) && fs::remove_file(folder.join(&name)).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Names of the regular files in `folder`; none if it does not exist. Names that are not Unicode
/// cannot be ones made here.
pub(crate) fn file_names(folder: &Path) -> io::Result<Vec<String>> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && let Ok(name) = entry.file_name().into_string()
        {
            names.push(name);
        }
    }
    Ok(names)
}

pub(crate) fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// `malware-YYYYMMDD-HHMMSSmmm.twidx`
fn is_index_name(name: &str) -> bool {
    name.strip_prefix("malware-")
        .and_then(|rest| rest.strip_suffix(".twidx"))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(date, time)| {
            date.len() == 8 && time.len() == 9 && is_number(date) && is_number(time)
        })
}

/// The temporary files of the download, of the build and of the schedule.
fn is_temporary_name(name: &str) -> bool {
    let numbers = |prefix: &str, most: usize| {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(".tmp"))
            .is_some_and(|rest| {
                (2..=most).contains(&rest.split('-').count()) && rest.split('-').all(is_number)
            })
    };
    name == SCHEDULE_PROVISIONAL || numbers("malware-download-", 2) || numbers("malware-build-", 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk with room for `0` more bytes.
    struct Disk(usize);

    impl Write for Disk {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            let written = buffer.len().min(self.0);
            self.0 -= written;
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn remembers_a_full_disk_even_if_the_caller_ignores_it() {
        let mut sink = Sink::new(Disk(5), MAX_DOWNLOAD_BYTES);
        assert!(sink.write_all(b"ten bytes!").is_err());
        assert_eq!(sink.received, 10);
        assert_eq!(
            sink.error.map(|error| error.kind()),
            Some(io::ErrorKind::StorageFull)
        );
    }

    #[test]
    fn stops_at_the_limit() {
        let mut sink = Sink::new(Vec::new(), 8);
        sink.write_all(b"12345678").unwrap();
        assert!(!sink.too_large);
        assert!(sink.write_all(b"9").is_err());
        assert!(sink.too_large);
        assert_eq!(sink.out, b"12345678");
    }
}
