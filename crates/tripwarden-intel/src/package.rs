//! Takes the text of the rules out of the published zip, in memory.

use std::fmt;
use std::io::{Cursor, Read};

use zip::ZipArchive;

use crate::directory::entry_names;
use crate::list::ListError;

/// The only entry read. No name from the zip is ever used to write anything.
const RULES_ENTRY: &str = "packages/core/yara-rules-core.yar";
/// The published package holds the rules and their folder.
const MAX_ENTRIES: u64 = 64;
/// Largest accepted text; the published one is under 8 MiB.
const MAX_TEXT_BYTES: u64 = 128 << 20;

/// Why the package that arrived cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageError {
    /// Nothing arrived, or the rules file holds nothing.
    Empty,
    /// The zip stops before its end, or what arrived is no zip.
    Truncated,
    /// A zip that cannot be read: damaged, a wrong checksum, or of another shape.
    NotAPackage,
    /// No rules file under the expected name.
    Missing,
    /// Two entries share a name.
    Duplicate,
    /// The entry with the rules is not a regular file.
    NotAFile,
    /// The text is larger than 128 MiB.
    TooLarge,
    /// The text is not UTF-8.
    NotText,
}

impl fmt::Display for PackageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the rules package is empty",
            Self::Truncated => "the rules package is incomplete",
            Self::NotAPackage => "the rules package cannot be read",
            Self::Missing => "the rules package has no rules file",
            Self::Duplicate => "the rules package repeats a name",
            Self::NotAFile => "the rules in the package are not a file",
            Self::TooLarge => "the rules in the package are too large",
            Self::NotText => "the rules in the package are not text",
        })
    }
}

impl std::error::Error for PackageError {}

pub(crate) fn rules_text(zip: &[u8]) -> Result<String, PackageError> {
    if zip.is_empty() {
        return Err(PackageError::Empty);
    }
    let mut source = Cursor::new(zip);
    let names = entry_names(&mut source, MAX_ENTRIES).map_err(|error| match error {
        ListError::Truncated => PackageError::Truncated,
        _ => PackageError::NotAPackage,
    })?;
    let mut sorted: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair.first() == pair.last()) {
        return Err(PackageError::Duplicate);
    }
    let index = names
        .iter()
        .position(|name| name == RULES_ENTRY.as_bytes())
        .ok_or(PackageError::Missing)?;

    source.set_position(0);
    let mut archive = ZipArchive::new(source).map_err(|_| PackageError::NotAPackage)?;
    // The library may take another name for an entry from its extra field, and keeps one entry of
    // each name: it must see the same entries as above.
    if archive.len() != names.len() {
        return Err(PackageError::NotAPackage);
    }
    let entry = archive
        .by_index(index)
        .map_err(|_| PackageError::NotAPackage)?;
    // A Unix type other than a regular file: a link, a device and so on.
    let kind = entry.unix_mode().unwrap_or(0) & 0o170_000;
    if !entry.is_file() || (kind != 0 && kind != 0o100_000) {
        return Err(PackageError::NotAFile);
    }
    let mut text = Vec::new();
    // Counted while extracting, whatever size the zip declares. The checksum is checked when the
    // end is reached; one byte past the limit tells a text that is too large from one that fits.
    entry
        .take(MAX_TEXT_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(|_| PackageError::NotAPackage)?;
    match text.len() as u64 {
        0 => Err(PackageError::Empty),
        length if length > MAX_TEXT_BYTES => Err(PackageError::TooLarge),
        _ => String::from_utf8(text).map_err(|_| PackageError::NotText),
    }
}
