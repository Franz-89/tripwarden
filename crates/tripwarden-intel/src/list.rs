//! Reads a list of SHA-256 digests, as text or as a zip holding one text file, and builds an index.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{Sha256, Timestamp};
use zip::ZipArchive;
use zip::result::ZipError;

use crate::directory::check_one_entry;
use crate::index::{FIELDS_LEN, HashIndex, IndexError, header_fields};

/// Largest accepted list, once uncompressed.
pub(crate) const MAX_LIST_BYTES: u64 = 512 << 20;
/// Bytes of a line that are looked at; a hash line is far shorter.
const MAX_LINE_BYTES: usize = 256;
/// Temporary files the hashes are split into, by their top 6 bits, so that each can be sorted in
/// memory on its own.
const PARTITIONS: usize = 64;
/// Most hashes, repeated ones included, sorted in memory at once: 4 MiB, which bounds the memory
/// taken by building. Digests spread evenly, so even the longest list accepted puts about 129,000 in
/// each partition; only a list made to crowd one range passes this.
const MAX_PARTITION_HASHES: u64 = 1 << 17;

/// The outcome of a successful [`build_index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub path: PathBuf,
    /// Hashes in the index.
    pub count: u64,
    /// Invalid lines left out.
    pub skipped: u64,
    /// Repeated hashes left out.
    pub duplicates: u64,
}

/// Why a list cannot be turned into an index.
#[derive(Debug)]
pub enum ListError {
    Io(io::Error),
    /// No hashes at all.
    Empty,
    /// The list or its zip stops before its end.
    Truncated,
    /// More than 1% of the hash lines are invalid.
    TooManyInvalidLines {
        invalid: u64,
        valid: u64,
    },
    /// Larger than 512 MiB once uncompressed.
    TooLarge,
    /// More hashes share a part of the range than digests ever do.
    Unbalanced,
    /// Some other content, a damaged zip, or a zip without exactly one file.
    NotAList,
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot build the hash index: {error}"),
            Self::Empty => f.write_str("the hash list is empty"),
            Self::Truncated => f.write_str("the hash list is truncated"),
            Self::TooManyInvalidLines { invalid, valid } => write!(
                f,
                "the hash list has too many invalid lines ({invalid} invalid, {valid} valid)"
            ),
            Self::TooLarge => f.write_str("the hash list is too large"),
            Self::Unbalanced => {
                f.write_str("the hash list is not one of digests: too many are alike")
            }
            Self::NotAList => f.write_str("not a hash list"),
        }
    }
}

impl std::error::Error for ListError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ListError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Builds a new index in `folder`, which must exist, from the list in `source`.
///
/// The index appears under its final name, `malware-YYYYMMDD-HHMMSSmmm.twidx` after `created` in
/// UTC, only once it is complete and verified. No existing file is replaced.
pub fn build_index(
    source: impl Read + Seek,
    folder: &Path,
    created: Timestamp,
) -> Result<Built, ListError> {
    Ok(prepare_index(source, folder, created)?.publish(folder, created)?)
}

/// A complete and verified index that still has a temporary name, which no start of the program
/// takes for the index to use. It is removed unless published.
pub(crate) struct Prepared {
    temporary: Temporary,
    provisional: PathBuf,
    pub(crate) count: u64,
    skipped: u64,
    duplicates: u64,
}

impl Prepared {
    /// Gives the index its final name, making it the newest one.
    pub(crate) fn publish(self, folder: &Path, created: Timestamp) -> io::Result<Built> {
        let path = free_name(folder, created)?;
        fs::rename(&self.provisional, &path)?;
        drop(self.temporary);
        Ok(Built {
            path,
            count: self.count,
            skipped: self.skipped,
            duplicates: self.duplicates,
        })
    }
}

/// Everything [`build_index`] does before the new index gets its final name, so that the caller can
/// still refuse it.
pub(crate) fn prepare_index(
    source: impl Read + Seek,
    folder: &Path,
    created: Timestamp,
) -> Result<Prepared, ListError> {
    // Declared first, so that it removes the files after they are closed.
    let mut temporary = Temporary(Vec::new());
    static BUILDS: AtomicU32 = AtomicU32::new(0);
    let stem = format!(
        "malware-build-{}-{}",
        std::process::id(),
        BUILDS.fetch_add(1, Ordering::Relaxed)
    );

    let mut writers = Vec::with_capacity(PARTITIONS);
    for number in 0..PARTITIONS {
        let path = folder.join(format!("{stem}-{number:02}.tmp"));
        writers.push(BufWriter::with_capacity(4096, File::create(&path)?));
        temporary.0.push(path);
    }
    let tally = read_source(source, MAX_LIST_BYTES, |hash| {
        writers[usize::from(hash[0] >> 2)].write_all(hash)
    })?;
    for mut writer in writers {
        writer.flush()?;
    }

    let mut count = 0;
    for path in &temporary.0 {
        let held = fs::metadata(path)?.len() / 32;
        if held > MAX_PARTITION_HASHES {
            return Err(ListError::Unbalanced);
        }
        let mut hashes = vec![[0; 32]; held as usize];
        File::open(path)?.read_exact(hashes.as_flattened_mut())?;
        hashes.sort_unstable();
        hashes.dedup();
        count += hashes.len() as u64;
        fs::write(path, hashes.as_flattened())?;
    }

    let provisional = folder.join(format!("{stem}.tmp"));
    let mut out = BufWriter::new(File::create(&provisional)?);
    let digest = write_index(&mut out, count, created, &temporary.0);
    temporary.0.push(provisional.clone());
    let mut file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.seek(SeekFrom::Start(FIELDS_LEN as u64))?;
    file.write_all(&digest?)?;
    file.sync_all()?;
    drop(file);
    HashIndex::open(&provisional).map_err(|error| match error {
        IndexError::Io(error) => error,
        other => io::Error::other(other),
    })?;

    Ok(Prepared {
        temporary,
        provisional,
        count,
        skipped: tally.invalid,
        duplicates: tally.valid - count,
    })
}

/// Files removed on drop, whether the build succeeded or not.
pub(crate) struct Temporary(pub(crate) Vec<PathBuf>);

impl Drop for Temporary {
    fn drop(&mut self) {
        for path in &self.0 {
            // Nothing can be done on failure; the provisional index is gone after its rename.
            let _ = fs::remove_file(path);
        }
    }
}

/// Writes the index with a blank digest, and returns the digest to put in its place.
fn write_index(
    out: &mut impl Write,
    count: u64,
    created: Timestamp,
    partitions: &[PathBuf],
) -> io::Result<[u8; 32]> {
    let fields = header_fields(count, created);
    let mut hasher = Hasher::new();
    hasher.update(fields);
    out.write_all(&fields)?;
    out.write_all(&[0; 32])?;
    for partition in partitions {
        let hashes = fs::read(partition)?;
        hasher.update(&hashes);
        out.write_all(&hashes)?;
    }
    out.flush()?;
    Ok(hasher.finalize().into())
}

/// Lines holding a hash, and lines that should have but do not.
#[derive(Debug, Default)]
struct Tally {
    valid: u64,
    invalid: u64,
}

/// Reads the list, passing every hash to `sink`, and judges it as a whole.
fn read_source(
    mut source: impl Read + Seek,
    limit: u64,
    sink: impl FnMut(&[u8; 32]) -> io::Result<()>,
) -> Result<Tally, ListError> {
    let mut magic = Vec::with_capacity(4);
    source.rewind()?;
    (&mut source).take(4).read_to_end(&mut magic)?;
    source.rewind()?;
    // A file header, or the end record of a zip with no files.
    if magic != b"PK\x03\x04" && magic != b"PK\x05\x06" {
        return read_lines(source, limit, sink);
    }
    check_one_entry(&mut source)?;
    source.rewind()?;
    let mut archive = ZipArchive::new(source).map_err(|error| match error {
        ZipError::Io(error) => stream_error(error),
        // The directory at the end is missing or does not hold together.
        ZipError::InvalidArchive(_) => ListError::Truncated,
        _ => ListError::NotAList,
    })?;
    let entry = archive.by_index(0).map_err(|error| match error {
        ZipError::Io(error) => stream_error(error),
        _ => ListError::NotAList,
    })?;
    if entry.is_dir() {
        return Err(ListError::NotAList);
    }
    read_lines(entry, limit, sink)
}

pub(crate) fn stream_error(error: io::Error) -> ListError {
    match error.kind() {
        io::ErrorKind::UnexpectedEof => ListError::Truncated,
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => ListError::NotAList,
        _ => ListError::Io(error),
    }
}

fn read_lines(
    source: impl Read,
    limit: u64,
    mut sink: impl FnMut(&[u8; 32]) -> io::Result<()>,
) -> Result<Tally, ListError> {
    // One byte past the limit tells a list that is too large from one that just fits.
    let mut reader = BufReader::with_capacity(64 * 1024, source.take(limit + 1));
    let mut tally = Tally::default();
    let mut line = Vec::with_capacity(MAX_LINE_BYTES);
    let mut overlong = false;
    let mut first = true;
    loop {
        let buffer = match reader.fill_buf() {
            Ok(buffer) => buffer,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(stream_error(error)),
        };
        let end_of_list = buffer.is_empty();
        let newline = buffer.iter().position(|&byte| byte == b'\n');
        let part = &buffer[..newline.unwrap_or(buffer.len())];
        let kept = part.len().min(MAX_LINE_BYTES - line.len());
        line.extend_from_slice(&part[..kept]);
        overlong |= kept < part.len();
        let consumed = newline.map_or(buffer.len(), |position| position + 1);
        reader.consume(consumed);
        if newline.is_none() && !end_of_list {
            continue;
        }
        if end_of_list && reader.get_ref().limit() == 0 {
            return Err(ListError::TooLarge);
        }

        let mut text = line.as_slice();
        if first {
            text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
            first = false;
        }
        text = text.trim_ascii();
        if !text.starts_with(b"#") && (overlong || !text.is_empty()) {
            text = text.strip_prefix(b"\"").unwrap_or(text);
            text = text.strip_suffix(b"\"").unwrap_or(text).trim_ascii();
            let hash = str::from_utf8(text)
                .ok()
                .and_then(|text| text.parse::<Sha256>().ok());
            match hash {
                Some(hash) if !overlong => {
                    sink(&hash.0)?;
                    tally.valid += 1;
                }
                _ => {
                    // The last line has no newline and is the beginning of a hash.
                    if end_of_list
                        && !text.is_empty()
                        && text.len() < 64
                        && text.iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err(ListError::Truncated);
                    }
                    tally.invalid += 1;
                }
            }
        }
        if end_of_list {
            break;
        }
        line.clear();
        overlong = false;
    }

    match tally {
        Tally {
            valid: 0,
            invalid: 0,
        } => Err(ListError::Empty),
        Tally { valid: 0, .. } => Err(ListError::NotAList),
        Tally { valid, invalid } if invalid.saturating_mul(100) > valid + invalid => {
            Err(ListError::TooManyInvalidLines { invalid, valid })
        }
        tally => Ok(tally),
    }
}

/// The first unused index name from `created` on, one millisecond at a time.
fn free_name(folder: &Path, created: Timestamp) -> io::Result<PathBuf> {
    for later in 0..1000 {
        let path = folder.join(file_name(created.0.saturating_add(later)));
        if !path.try_exists()? {
            return Ok(path);
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

fn file_name(millis: i64) -> String {
    format!("malware-{}.twidx", stamp(millis))
}

/// `YYYYMMDD-HHMMSSmmm` in UTC, for the names of dated files.
pub(crate) fn stamp(millis: i64) -> String {
    const DAY: i64 = 86_400_000;
    let (year, month, day) = civil_date(millis.div_euclid(DAY));
    let time = millis.rem_euclid(DAY);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}{:03}",
        time / 3_600_000,
        time / 60_000 % 60,
        time / 1000 % 60,
        time % 1000
    )
}

/// Gregorian date of a day counted from 1970-01-01 (Howard Hinnant's `civil_from_days`).
fn civil_date(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Months are counted from March, so that the leap day ends the year.
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = (month_from_march + 2) % 12 + 1;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// A disk with room for `0` more bytes.
    struct Disk(usize);

    impl Write for Disk {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if buffer.len() > self.0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.0 -= buffer.len();
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn list(hashes: u8) -> Cursor<String> {
        Cursor::new(
            (0..hashes)
                .map(|i| format!("{}\n", Sha256([i; 32])))
                .collect(),
        )
    }

    fn is_disk_full(error: &ListError) -> bool {
        matches!(error, ListError::Io(error) if error.kind() == io::ErrorKind::StorageFull)
    }

    #[test]
    fn a_full_disk_while_splitting_is_an_io_error() {
        let mut disk = Disk(100);
        let error = read_source(list(10), MAX_LIST_BYTES, |hash| disk.write_all(hash)).unwrap_err();
        assert!(is_disk_full(&error), "{error:?}");
    }

    #[test]
    fn a_full_disk_while_writing_the_index_is_an_io_error() {
        for room in [0, 40] {
            let error = write_index(&mut Disk(room), 0, Timestamp(0), &[]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        }
    }

    #[test]
    fn a_list_over_the_size_limit_is_rejected() {
        // Two lines of 65 bytes each.
        let read = |limit| read_source(list(2), limit, |_| Ok(()));
        assert_eq!(read(130).unwrap().valid, 2);
        for limit in [1, 65, 100, 129] {
            assert!(matches!(read(limit), Err(ListError::TooLarge)), "{limit}");
        }
    }

    #[test]
    fn dates_follow_the_calendar() {
        assert_eq!(file_name(0), "malware-19700101-000000000.twidx");
        // 2000-02-29 and 2100-03-01, on either side of the century leap rules.
        assert_eq!(
            file_name(951_782_400_000),
            "malware-20000229-000000000.twidx"
        );
        assert_eq!(
            file_name(4_107_542_400_000),
            "malware-21000301-000000000.twidx"
        );
    }
}
