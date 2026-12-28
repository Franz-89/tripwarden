//! Keeping the rules current: when to fetch the published package, and whether to accept what
//! arrived.
//!
//! The download is done by the caller through [`Fetch`] and the compilation through [`Compile`].
//! The package is held in memory, and so is its text, which is never written to disk: an antivirus
//! would take it for the malware it describes.
//!
//! At most one attempt a day is made. Its time is recorded in the folder before the download, so
//! that neither a crash nor a failing network leads to a loop. There are two exceptions. After a
//! download that brought no data the next attempt is an hour later: the network may only not have
//! been up yet. A compiler of another version, which may be unable to read what the old one wrote,
//! gets one attempt at once.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{Sha256, Timestamp};

use crate::list::Temporary;
use crate::package::{PackageError, rules_text};
use crate::rules::{
    CurrentError, CurrentRules, MAX_COMPILED_BYTES, Manifest, free_compiled_name, measure,
    remove_leftovers,
};
use crate::update::{DownloadError, Sink};

/// The core set of YARA Forge, latest release.
pub const RULES_URL: &str =
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
/// Largest accepted zip.
const MAX_PACKAGE_BYTES: u64 = 32 << 20;
/// Fewer rules than this is not the published set.
const MIN_RULES: u64 = 1000;
const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// File holding the time of the next permitted attempt and the compiler of the last one, and the
/// name it is written under first.
const SCHEDULE: &str = "yara-update.txt";
const SCHEDULE_PROVISIONAL: &str = "yara-update.tmp";
/// Far more than a number and a digest take.
const MAX_SCHEDULE_BYTES: u64 = 128;

/// Fetches a public address over the network.
pub trait Fetch {
    /// Writes the body of the answer to `out` as it arrives. A failed write is returned as
    /// [`DownloadError::Write`].
    ///
    /// Redirects are followed only to addresses [`is_allowed_address`](crate::is_allowed_address)
    /// accepts.
    fn fetch(&mut self, url: &str, out: &mut dyn Write) -> Result<(), DownloadError>;
}

/// Compiles rules.
pub trait Compile {
    /// Identifies the compiler and the format it writes: it must change whenever files written
    /// before may no longer load.
    fn version(&self) -> String;

    /// Compiles `rules` into `target`, a file that does not exist yet. The text must not be written
    /// to disk. A provisional file, if one is used, is `target` with `.tmp` added.
    fn compile(&mut self, rules: &str, target: &Path) -> Result<Compiled, CompileError>;
}

/// The outcome of a successful compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compiled {
    /// Rules written to the file.
    pub rules: u64,
}

/// Why a compilation failed. It deliberately has no room for text: compilers quote the source in
/// their messages, and an error is something that gets logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileError {
    /// Not one rule could be compiled.
    NoRules,
    /// The compiler could not be run or did not finish.
    Failed,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRules => "no rule could be compiled",
            Self::Failed => "the rules compiler failed",
        })
    }
}

impl std::error::Error for CompileError {}

/// The outcome of a successful [`RulesUpdater::update`].
#[derive(Debug)]
pub enum RulesUpdate {
    /// Too early for another attempt.
    NotDue { next: Timestamp },
    /// The published package is the one the current rules come from.
    Unchanged { rules: u64 },
    /// New compiled rules replace the current ones.
    Installed(CurrentRules),
}

/// Why there are no new rules. The current ones are kept.
#[derive(Debug)]
pub enum RulesError {
    /// HTTP 401 or 403.
    Refused,
    /// HTTP 429.
    RateLimited,
    /// Any other unsuccessful HTTP status.
    Status(u16),
    /// No complete answer.
    Network(io::ErrorKind),
    /// The download exceeds 32 MiB.
    TooLarge,
    Package(PackageError),
    Compile(CompileError),
    /// The compiler reported success without a file, or with an empty or oversized one.
    NoCompiledFile,
    /// Fewer than 1,000 rules.
    TooFewRules {
        found: u64,
    },
    /// Less than half as many rules as before.
    MuchSmaller {
        previous: u64,
        found: u64,
    },
    Io(io::Error),
}

impl fmt::Display for RulesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused => f.write_str("the download of the rules was refused"),
            Self::RateLimited => f.write_str("too many downloads of the rules"),
            Self::Status(status) => write!(f, "the rules site answered with status {status}"),
            Self::Network(kind) => write!(f, "cannot download the rules: {kind}"),
            Self::TooLarge => f.write_str("the downloaded rules package is too large"),
            Self::Package(error) => error.fmt(f),
            Self::Compile(error) => error.fmt(f),
            Self::NoCompiledFile => f.write_str("the compiler left no usable file"),
            Self::TooFewRules { found } => write!(f, "too few rules: {found}"),
            Self::MuchSmaller { previous, found } => write!(
                f,
                "the new rules are suspiciously few: {found}, {previous} before"
            ),
            Self::Io(error) => write!(f, "cannot update the rules: {error}"),
        }
    }
}

impl std::error::Error for RulesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for RulesError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Updates the rules in one folder. Only one update of a folder may run at a time.
#[derive(Debug)]
pub struct RulesUpdater {
    folder: PathBuf,
}

impl RulesUpdater {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder }
    }

    /// Fetches the package and compiles it, if it is time to and it is not the one already in use.
    /// The folder is created if it is missing.
    ///
    /// The file replaced is deleted only at the next attempt, as it may still be being read.
    pub fn update(
        &mut self,
        now: Timestamp,
        source: &mut dyn Fetch,
        compiler: &mut dyn Compile,
    ) -> Result<RulesUpdate, RulesError> {
        fs::create_dir_all(&self.folder)?;
        let manifest = match Manifest::read(&self.folder) {
            Ok(manifest) => manifest,
            Err(CurrentError::Damaged) => None,
            Err(CurrentError::Io(error)) => return Err(RulesError::Io(error)),
        };
        let version = digest(compiler.version().as_bytes());
        if let Some((next, tried)) = self.scheduled()
            && next > now.0
            // A compiler of another version than the current rules, not tried yet.
            && (tried == version || manifest.as_ref().is_none_or(|m| m.compiler == version))
        {
            let latest = now.0.saturating_add(DAY);
            // Further ahead than one wait: the clock was moved back. Wait from where it is now.
            if next > latest {
                self.schedule(latest, tried)?;
            }
            return Ok(RulesUpdate::NotDue {
                next: Timestamp(next.min(latest)),
            });
        }
        // Without a record of this attempt, nothing would stop the next one: do not download.
        self.schedule(now.0.saturating_add(DAY), version)?;
        remove_leftovers(&self.folder, manifest.as_ref().map(|m| m.file.as_str()))?;

        let zip = match fetch(source) {
            Ok(zip) => zip,
            Err((error, received)) => {
                if received == 0 {
                    // If this cannot be written, the time recorded before the download remains.
                    let _ = self.schedule(now.0.saturating_add(HOUR), version);
                }
                return Err(error);
            }
        };
        let package = digest(&zip);
        if let Some(current) = &manifest
            && current.package == package
            && current.compiler == version
            && current.verify(&self.folder).is_ok()
        {
            return Ok(RulesUpdate::Unchanged {
                rules: current.rules,
            });
        }
        let text = rules_text(&zip).map_err(RulesError::Package)?;
        drop(zip);

        let file = free_compiled_name(&self.folder, now)?;
        let target = self.folder.join(&file);
        // Removed unless the manifest comes to name it.
        let mut unwanted = Temporary(vec![
            target.clone(),
            self.folder.join(format!("{file}.tmp")),
        ]);
        let compiled = compiler
            .compile(&text, &target)
            .map_err(RulesError::Compile)?;
        let (length, content) = written(&target)?;
        let found = compiled.rules;
        if found < MIN_RULES {
            return Err(RulesError::TooFewRules { found });
        }
        if let Some(previous) = manifest.as_ref().map(|m| m.rules)
            && found.saturating_mul(2) < previous
        {
            return Err(RulesError::MuchSmaller { previous, found });
        }
        let manifest = Manifest {
            created: now,
            rules: found,
            package,
            file,
            length,
            digest: content,
            compiler: version,
        };
        manifest.write(&self.folder)?;
        unwanted.0.clear();
        Ok(RulesUpdate::Installed(manifest.current(&self.folder)))
    }

    /// The recorded time of the next permitted attempt and the compiler of the last one. A missing
    /// or damaged record is none.
    fn scheduled(&self) -> Option<(i64, Sha256)> {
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
        let (next, compiler) = text.split_once(' ')?;
        Some((next.parse().ok()?, compiler.parse().ok()?))
    }

    fn schedule(&self, next: i64, compiler: Sha256) -> io::Result<()> {
        let provisional = self.folder.join(SCHEDULE_PROVISIONAL);
        let mut file = File::create(&provisional)?;
        write!(file, "{next} {compiler}")?;
        file.sync_all()?;
        drop(file);
        fs::rename(provisional, self.folder.join(SCHEDULE))
    }
}

fn digest(bytes: &[u8]) -> Sha256 {
    Sha256(Hasher::digest(bytes).into())
}

/// The package, held in memory. With an error comes how many bytes had arrived.
fn fetch(source: &mut dyn Fetch) -> Result<Vec<u8>, (RulesError, u64)> {
    let mut sink = Sink::new(Vec::new(), MAX_PACKAGE_BYTES);
    let answer = source.fetch(RULES_URL, &mut sink);
    let error = match answer {
        // What the sink saw is more reliable than what the caller made of it.
        _ if sink.too_large => RulesError::TooLarge,
        Ok(()) => return Ok(sink.out),
        Err(DownloadError::Rejected) => RulesError::Refused,
        Err(DownloadError::RateLimited { .. }) => RulesError::RateLimited,
        Err(DownloadError::Status(status)) => RulesError::Status(status),
        Err(DownloadError::Network(kind)) => RulesError::Network(kind),
        Err(DownloadError::Write(error)) => RulesError::Io(error),
    };
    Err((error, sink.received))
}

/// Makes sure that the compiled file exists and holds something, puts it on disk for good, and
/// returns its length and digest.
fn written(target: &Path) -> Result<(u64, Sha256), RulesError> {
    // Write access too: without it Windows does not flush.
    let file = match OpenOptions::new().read(true).write(true).open(target) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(RulesError::NoCompiledFile);
        }
        Err(error) => return Err(RulesError::Io(error)),
    };
    let length = file.metadata()?.len();
    if length == 0 || length > MAX_COMPILED_BYTES {
        return Err(RulesError::NoCompiledFile);
    }
    file.sync_all()?;
    Ok(measure(file)?)
}
