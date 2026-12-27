//! On-disk index of SHA-256 digests.
//!
//! All integers are little endian:
//!
//! | bytes      | content                                                  |
//! |------------|----------------------------------------------------------|
//! | 8          | magic `TWHASHES`                                         |
//! | 4          | format version (`u32`)                                   |
//! | 8          | number of hashes (`u64`)                                 |
//! | 8          | creation time, Unix milliseconds (`i64`)                 |
//! | 32         | SHA-256 of the 28 bytes above followed by all the hashes |
//! | 32 × count | hashes, strictly ascending                               |

use std::cmp::Ordering;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{HashLookup, KnownMalware, MalwareSource, Sha256, Timestamp};

use crate::list::MAX_LIST_BYTES;

const MAGIC: &[u8; 8] = b"TWHASHES";
const VERSION: u32 = 1;
/// Length of the header fields covered by the digest, which follows them.
pub(crate) const FIELDS_LEN: usize = 28;
const HEADER_LEN: usize = FIELDS_LEN + 32;
const HASH_LEN: u64 = 32;
/// Most hashes [`crate::build_index`] can put in an index: every line of the longest list it
/// accepts, 64 digits and a newline, the last one perhaps without it.
const MAX_HASHES: u64 = (MAX_LIST_BYTES + 1) / 65;
/// Hashes read at once while verifying: 64 KiB.
const VERIFY_HASHES: u64 = 2048;
/// Largest number of hashes read at once by a lookup: 4 KiB.
const LOOKUP_HASHES: u64 = 128;
/// Number of distinct 16-bit hash prefixes.
const PREFIXES: usize = 1 << 16;

/// The header fields that precede the digest.
pub(crate) fn header_fields(count: u64, created: Timestamp) -> [u8; FIELDS_LEN] {
    let mut fields = [0; FIELDS_LEN];
    fields[..8].copy_from_slice(MAGIC);
    fields[8..12].copy_from_slice(&VERSION.to_le_bytes());
    fields[12..20].copy_from_slice(&count.to_le_bytes());
    fields[20..].copy_from_slice(&created.0.to_le_bytes());
    fields
}

/// Why an index cannot be opened.
#[derive(Debug)]
pub enum IndexError {
    Io(io::Error),
    /// The file does not start like an index.
    NotAnIndex,
    UnsupportedVersion(u32),
    /// Wrong length, order or digest.
    Corrupt,
    /// No hashes, or more than any list gives.
    Count(u64),
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot read the hash index: {error}"),
            Self::NotAnIndex => f.write_str("not a hash index"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported hash index version {version}")
            }
            Self::Corrupt => f.write_str("corrupt hash index"),
            Self::Count(count) => write!(f, "a hash index cannot hold {count} hashes"),
        }
    }
}

impl std::error::Error for IndexError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IndexError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// A verified index, kept open. Only a table of 256 KiB stays in memory.
pub struct HashIndex {
    file: Mutex<File>,
    /// For each 16-bit prefix, the position of its first hash; one more entry holds the count.
    table: Vec<u32>,
    count: u64,
    created: Timestamp,
    path: PathBuf,
}

impl HashIndex {
    /// Opens an index after reading it whole once, to verify it.
    pub fn open(path: &Path) -> Result<Self, IndexError> {
        let mut file = File::open(path)?;
        let length = file.metadata()?.len();

        let mut header = Vec::with_capacity(HEADER_LEN);
        (&mut file)
            .take(HEADER_LEN as u64)
            .read_to_end(&mut header)?;
        let Some(rest) = header.strip_prefix(MAGIC) else {
            return Err(IndexError::NotAnIndex);
        };
        let (version, rest) = rest.split_first_chunk().ok_or(IndexError::Corrupt)?;
        let version = u32::from_le_bytes(*version);
        if version != VERSION {
            return Err(IndexError::UnsupportedVersion(version));
        }
        let (count, rest) = rest.split_first_chunk().ok_or(IndexError::Corrupt)?;
        let (created, digest) = rest.split_first_chunk().ok_or(IndexError::Corrupt)?;
        let count = u64::from_le_bytes(*count);
        let expected = count
            .checked_mul(HASH_LEN)
            .and_then(|hashes| hashes.checked_add(HEADER_LEN as u64));
        if digest.len() != 32 || expected != Some(length) {
            return Err(IndexError::Corrupt);
        }
        // Refused before the hashes are read. The limit also lets positions be stored as `u32`.
        if count == 0 || count > MAX_HASHES {
            return Err(IndexError::Count(count));
        }

        let mut hasher = Hasher::new();
        hasher.update(&header[..FIELDS_LEN]);
        let mut table = vec![0u32; PREFIXES + 1];
        let mut buffer = vec![0; (VERIFY_HASHES * HASH_LEN) as usize];
        let mut previous: Option<[u8; 32]> = None;
        let mut remaining = count;
        while remaining > 0 {
            let hashes = remaining.min(VERIFY_HASHES);
            let block = &mut buffer[..(hashes * HASH_LEN) as usize];
            file.read_exact(block)?;
            hasher.update(&*block);
            for hash in block.as_chunks::<32>().0 {
                if previous.is_some_and(|previous| previous >= *hash) {
                    return Err(IndexError::Corrupt);
                }
                previous = Some(*hash);
                table[prefix(hash) + 1] += 1;
            }
            remaining -= hashes;
        }
        let computed: [u8; 32] = hasher.finalize().into();
        if computed != digest {
            return Err(IndexError::Corrupt);
        }
        let mut total = 0;
        for entry in &mut table {
            total += *entry;
            *entry = total;
        }

        Ok(Self {
            file: Mutex::new(file),
            table,
            count,
            created: Timestamp(i64::from_le_bytes(*created)),
            path: path.to_path_buf(),
        })
    }

    /// Whether `hash` is in the list, reading from disk.
    pub fn contains(&self, hash: &Sha256) -> io::Result<bool> {
        let prefix = prefix(&hash.0);
        let mut low = u64::from(self.table[prefix]);
        let mut high = u64::from(self.table[prefix + 1]);
        if low == high {
            return Ok(false);
        }
        // A panic while the lock was held cannot leave the file in a bad state: every read seeks.
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let mut buffer = [0; (LOOKUP_HASHES * HASH_LEN) as usize];
        // Real hashes spread evenly, but a crafted list may crowd a prefix: narrow it down first.
        while high - low > LOOKUP_HASHES {
            let middle = low + (high - low) / 2;
            let probe = read_hashes(&mut file, middle, &mut buffer[..32])?;
            match probe.cmp(hash.0.as_slice()) {
                Ordering::Less => low = middle + 1,
                Ordering::Greater => high = middle,
                Ordering::Equal => return Ok(true),
            }
        }
        let length = ((high - low) * HASH_LEN) as usize;
        let block = read_hashes(&mut file, low, &mut buffer[..length])?;
        Ok(block.as_chunks::<32>().0.binary_search(&hash.0).is_ok())
    }

    /// Number of hashes.
    pub fn len(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// When the list was turned into this index.
    pub fn created(&self) -> Timestamp {
        self.created
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for HashIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashIndex")
            .field("path", &self.path)
            .field("count", &self.count)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl HashLookup for HashIndex {
    /// A read error gives `None`, the same as an unknown hash: [`HashIndex::contains`] tells them
    /// apart.
    fn lookup(&self, hash: &Sha256) -> Option<KnownMalware> {
        matches!(self.contains(hash), Ok(true)).then_some(KnownMalware {
            name: None,
            source: MalwareSource::HashList,
        })
    }
}

fn prefix(hash: &[u8; 32]) -> usize {
    usize::from(u16::from_be_bytes([hash[0], hash[1]]))
}

/// Fills `buffer` with the hashes starting at `position`.
fn read_hashes<'a>(file: &mut File, position: u64, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
    file.seek(SeekFrom::Start(HEADER_LEN as u64 + position * HASH_LEN))?;
    file.read_exact(buffer)?;
    Ok(buffer)
}
