//! Which compiled rules are valid.
//!
//! Compiled rules get a new dated name each time. A small manifest next to them names the valid
//! file and is replaced in one step, so that a stop at any moment leaves either the old rules or
//! the new ones. A dated file the manifest does not name is a leftover.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{Sha256, Timestamp};

use crate::list::stamp;
use crate::update::{file_names, is_number};

const MANIFEST: &str = "yara-rules.manifest";
const MANIFEST_PROVISIONAL: &str = "yara-rules.manifest.tmp";
const FIRST_LINE: &str = "tripwarden-rules 1";
/// Far more than a manifest takes.
const MAX_MANIFEST_BYTES: u64 = 1024;
/// Largest compiled file, the same the scanner reads.
pub(crate) const MAX_COMPILED_BYTES: u64 = 256 << 20;

/// The compiled rules to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentRules {
    pub path: PathBuf,
    /// Rules in the file.
    pub rules: u64,
    /// When they were compiled.
    pub created: Timestamp,
    /// Digest of the zip they come from.
    pub package: Sha256,
}

/// Why the rules in the folder cannot be used.
#[derive(Debug)]
pub enum CurrentError {
    /// The manifest cannot be understood, or the file it names is missing or is not as recorded.
    /// The next due update rebuilds it.
    Damaged,
    Io(io::Error),
}

impl fmt::Display for CurrentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Damaged => f.write_str("the compiled rules are damaged or missing"),
            Self::Io(error) => write!(f, "cannot read the compiled rules: {error}"),
        }
    }
}

impl std::error::Error for CurrentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Damaged => None,
            Self::Io(error) => Some(error),
        }
    }
}

/// The rules in `folder`, after checking the length and digest of their file; none if nothing was
/// ever installed there.
pub fn current_rules(folder: &Path) -> Result<Option<CurrentRules>, CurrentError> {
    let Some(manifest) = Manifest::read(folder)? else {
        return Ok(None);
    };
    manifest.verify(folder)?;
    Ok(Some(manifest.current(folder)))
}

#[derive(Debug)]
pub(crate) struct Manifest {
    pub(crate) created: Timestamp,
    pub(crate) rules: u64,
    pub(crate) package: Sha256,
    /// Name of the compiled file, always a dated one.
    pub(crate) file: String,
    pub(crate) length: u64,
    pub(crate) digest: Sha256,
    /// Digest of the version of the compiler.
    pub(crate) compiler: Sha256,
}

impl Manifest {
    pub(crate) fn read(folder: &Path) -> Result<Option<Self>, CurrentError> {
        let file = match File::open(folder.join(MANIFEST)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(CurrentError::Io(error)),
        };
        let mut bytes = Vec::new();
        // One byte more than the limit tells a manifest that is too long from one that just fits.
        file.take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(CurrentError::Io)?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(CurrentError::Damaged);
        }
        str::from_utf8(&bytes)
            .ok()
            .and_then(Self::parse)
            .map(Some)
            .ok_or(CurrentError::Damaged)
    }

    fn parse(text: &str) -> Option<Self> {
        // The last newline shows that the last line is whole.
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != FIRST_LINE {
            return None;
        }
        let mut value = |key: &str| lines.next()?.strip_prefix(key)?.strip_prefix(' ');
        let manifest = Self {
            created: Timestamp(value("created")?.parse().ok()?),
            rules: value("rules")?.parse().ok()?,
            package: value("package")?.parse().ok()?,
            // Only a name made here: nothing else is ever opened.
            file: value("file")
                .filter(|name| is_compiled_name(name))?
                .to_owned(),
            length: value("length")?.parse().ok()?,
            digest: value("sha256")?.parse().ok()?,
            compiler: value("compiler")?.parse().ok()?,
        };
        lines.next().is_none().then_some(manifest)
    }

    /// Replaces the manifest in `folder` in one step: from then on this one is what counts.
    pub(crate) fn write(&self, folder: &Path) -> io::Result<()> {
        let provisional = folder.join(MANIFEST_PROVISIONAL);
        let mut file = File::create(&provisional)?;
        write!(
            file,
            "{FIRST_LINE}\ncreated {}\nrules {}\npackage {}\nfile {}\nlength {}\nsha256 {}\n\
             compiler {}\n",
            self.created.0,
            self.rules,
            self.package,
            self.file,
            self.length,
            self.digest,
            self.compiler
        )?;
        file.sync_all()?;
        drop(file);
        fs::rename(provisional, folder.join(MANIFEST))
    }

    /// Whether the file it names is as recorded.
    pub(crate) fn verify(&self, folder: &Path) -> Result<(), CurrentError> {
        let damaged_if_missing = |error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => CurrentError::Damaged,
            _ => CurrentError::Io(error),
        };
        let file = File::open(folder.join(&self.file)).map_err(damaged_if_missing)?;
        let (length, digest) = measure(file).map_err(CurrentError::Io)?;
        if (length, digest) != (self.length, self.digest) {
            return Err(CurrentError::Damaged);
        }
        Ok(())
    }

    pub(crate) fn current(&self, folder: &Path) -> CurrentRules {
        CurrentRules {
            path: folder.join(&self.file),
            rules: self.rules,
            created: self.created,
            package: self.package,
        }
    }
}

/// Length and digest of a compiled file; a longer one than any accepted stops one byte past the
/// limit, which no record matches.
pub(crate) fn measure(file: File) -> io::Result<(u64, Sha256)> {
    let mut hasher = Hasher::new();
    let mut reader = file.take(MAX_COMPILED_BYTES + 1);
    let mut buffer = vec![0; 64 * 1024];
    let mut length = 0;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        hasher.update(buffer.get(..read).unwrap_or_default());
        length += read as u64;
    }
    Ok((length, Sha256(hasher.finalize().into())))
}

/// An unused dated name for compiled rules, from `now` on, one millisecond at a time.
pub(crate) fn free_compiled_name(folder: &Path, now: Timestamp) -> io::Result<String> {
    // Years of four digits, whatever the clock says.
    let from = now.0.clamp(0, 253_000_000_000_000);
    for later in 0..1000 {
        let name = format!("yara-rules-{}.compiled", stamp(from + later));
        if !folder.join(&name).try_exists()? {
            return Ok(name);
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// `yara-rules-YYYYMMDD-HHMMSSmmm.compiled`
fn is_compiled_name(name: &str) -> bool {
    name.strip_prefix("yara-rules-")
        .and_then(|rest| rest.strip_suffix(".compiled"))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(date, time)| {
            date.len() == 8 && time.len() == 9 && is_number(date) && is_number(time)
        })
}

/// Deletes what an update that was stopped, or an earlier one, left behind: every dated file but
/// `keep`, and the provisional ones. A file that cannot be deleted is left for the next time.
pub(crate) fn remove_leftovers(folder: &Path, keep: Option<&str>) -> io::Result<()> {
    for name in file_names(folder)? {
        // The scanner writes under its target's name with `.tmp` added, then renames.
        let provisional = name.strip_suffix(".tmp").is_some_and(is_compiled_name);
        let old = is_compiled_name(&name) && keep != Some(name.as_str());
        if provisional || old || name == MANIFEST_PROVISIONAL {
            let _ = fs::remove_file(folder.join(name));
        }
    }
    Ok(())
}
