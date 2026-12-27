mod common;

use std::fs;
use std::io::{self, Cursor};
use std::path::PathBuf;

use common::{Folder, fake};
use sha2::{Digest, Sha256 as Hasher};
use tripwarden_core::{HashLookup, KnownMalware, MalwareSource, Sha256, Timestamp};
use tripwarden_intel::{HashIndex, IndexError, build_index};

fn build(folder: &Folder, hashes: &[Sha256]) -> PathBuf {
    let list: String = hashes.iter().map(|hash| format!("{hash}\n")).collect();
    build_index(Cursor::new(list), folder.path(), Timestamp(1000))
        .unwrap()
        .path
}

fn open_bytes(bytes: &[u8]) -> Result<HashIndex, IndexError> {
    let folder = Folder::new();
    let path = folder.path().join("index");
    fs::write(&path, bytes).unwrap();
    HashIndex::open(&path)
}

fn valid_index() -> Vec<u8> {
    let folder = Folder::new();
    let hashes: Vec<Sha256> = (0..50).map(fake).collect();
    fs::read(build(&folder, &hashes)).unwrap()
}

/// Recomputes the digest, so that only the check under test can fail.
fn sign(bytes: &mut [u8]) {
    let mut hasher = Hasher::new();
    hasher.update(&bytes[..28]);
    hasher.update(&bytes[60..]);
    let digest: [u8; 32] = hasher.finalize().into();
    bytes[28..60].copy_from_slice(&digest);
}

#[test]
fn has_the_documented_layout() {
    let bytes = valid_index();
    assert_eq!(&bytes[..8], b"TWHASHES");
    assert_eq!(bytes[8..12], 1u32.to_le_bytes());
    assert_eq!(bytes[12..20], 50u64.to_le_bytes());
    assert_eq!(bytes[20..28], 1000i64.to_le_bytes());
    assert_eq!(bytes.len(), 60 + 50 * 32);
    let mut signed = bytes.clone();
    sign(&mut signed);
    assert_eq!(signed, bytes);
}

#[test]
fn finds_exactly_the_stored_hashes() {
    let folder = Folder::new();
    let mut hashes: Vec<Sha256> = (0..5000).map(fake).collect();
    hashes.push(Sha256([0; 32]));
    hashes.push(Sha256([0xff; 32]));
    let path = build(&folder, &hashes);
    let index = HashIndex::open(&path).unwrap();
    assert_eq!(index.len(), 5002);
    assert!(!index.is_empty());
    assert_eq!(index.created(), Timestamp(1000));
    assert_eq!(index.path(), path);
    for hash in &hashes {
        assert!(index.contains(hash).unwrap());
        let mut near = *hash;
        near.0[31] ^= 1;
        assert!(!index.contains(&near).unwrap());
    }
    assert_eq!(
        index.lookup(&fake(1)),
        Some(KnownMalware {
            name: None,
            source: MalwareSource::HashList
        })
    );
    assert_eq!(index.lookup(&fake(5000)), None);
}

#[test]
fn searches_a_prefix_shared_by_many_hashes() {
    let folder = Folder::new();
    let shared = |i: u32| {
        let mut hash = [7; 32];
        hash[2..6].copy_from_slice(&i.to_be_bytes());
        Sha256(hash)
    };
    let hashes: Vec<Sha256> = (0..3000).map(|i| shared(i * 2)).collect();
    let index = HashIndex::open(&build(&folder, &hashes)).unwrap();
    for i in 0..6001 {
        assert_eq!(
            index.contains(&shared(i)).unwrap(),
            i % 2 == 0 && i < 6000,
            "{i}"
        );
    }
}

#[test]
fn can_be_shared_between_threads() {
    fn shared<T: Send + Sync>() {}
    shared::<HashIndex>();
}

#[test]
fn a_read_error_is_not_a_match() {
    let folder = Folder::new();
    let path = build(&folder, &[fake(1)]);
    let index = HashIndex::open(&path).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(60)
        .unwrap();
    assert_eq!(
        index.contains(&fake(1)).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(index.lookup(&fake(1)), None);
}

#[test]
fn refuses_what_is_not_an_index() {
    for bytes in [
        &b""[..],
        b"TWHA",
        b"not an index at all, but long enough to hold a header....",
    ] {
        assert!(matches!(open_bytes(bytes), Err(IndexError::NotAnIndex)));
    }
    let folder = Folder::new();
    let missing = HashIndex::open(&folder.path().join("missing"));
    assert!(matches!(missing, Err(IndexError::Io(_))));
}

#[test]
fn refuses_another_version() {
    let mut bytes = valid_index();
    bytes[8] = 2;
    assert!(matches!(
        open_bytes(&bytes),
        Err(IndexError::UnsupportedVersion(2))
    ));
}

#[test]
fn refuses_a_corrupt_index() {
    let valid = valid_index();
    assert!(open_bytes(&valid).is_ok());
    let corrupt = |bytes: &[u8]| matches!(open_bytes(bytes), Err(IndexError::Corrupt));

    for length in [8, 12, 59, 60, valid.len() - 1, valid.len() - 32] {
        assert!(corrupt(&valid[..length]), "cut at {length}");
    }
    assert!(corrupt(&[&valid[..], &[0]].concat()));
    assert!(corrupt(&[&valid[..], &[0xff; 32]].concat()));
    for position in [12, 20, 28, 60, valid.len() - 1] {
        let mut bytes = valid.clone();
        bytes[position] ^= 1;
        assert!(corrupt(&bytes), "flip at {position}");
    }
    for count in [u64::MAX, u64::from(u32::MAX) + 1, 1 << 59] {
        let mut bytes = valid.clone();
        bytes[12..20].copy_from_slice(&count.to_le_bytes());
        sign(&mut bytes);
        assert!(corrupt(&bytes), "count {count}");
    }

    let mut swapped = valid.clone();
    swapped[60..124].rotate_left(32);
    sign(&mut swapped);
    assert!(corrupt(&swapped));

    let mut repeated = valid.clone();
    repeated.copy_within(60..92, 92);
    sign(&mut repeated);
    assert!(corrupt(&repeated));
}

#[test]
fn refuses_an_impossible_number_of_hashes() {
    let mut empty = valid_index()[..60].to_vec();
    empty[12..20].copy_from_slice(&0u64.to_le_bytes());
    sign(&mut empty);
    assert!(matches!(open_bytes(&empty), Err(IndexError::Count(0))));

    // The longest list accepted holds one hash every 65 of its 512 MiB. The file is sparse, and
    // is refused from its header and length, without reading the hashes.
    let count: u64 = ((512 << 20) + 1) / 65 + 1;
    let folder = Folder::new();
    let path = folder.path().join("large");
    let mut header = valid_index()[..60].to_vec();
    header[12..20].copy_from_slice(&count.to_le_bytes());
    fs::write(&path, header).unwrap();
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_len(60 + count * 32).unwrap();
    let result = HashIndex::open(&path);
    assert!(
        matches!(result, Err(IndexError::Count(found)) if found == count),
        "{result:?}"
    );
}
