mod common;

use std::io::{self, Write};

use common::*;
use tripwarden_quarantine::*;

/// Restores into memory; what was written is dropped when the container is refused.
fn restore(container: &[u8]) -> Result<(Vec<u8>, Opened), OpenError> {
    let mut file = Vec::new();
    let opened = open(container, &mut file)?;
    Ok((file, opened))
}

/// Bytes that differ from block to block, so that misplaced blocks would show.
fn varied(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[test]
fn file_streams_and_metadata_come_back_identical() {
    let file = varied(200_000);
    let streams = vec![
        Stream {
            name: "big".into(),
            content: varied(100_000),
        },
        Stream {
            name: "empty".into(),
            content: Vec::new(),
        },
        Stream {
            name: "last".into(),
            content: b"x".to_vec(),
        },
    ];
    let (restored, opened) = restore(&container(&file, &streams)).unwrap();
    assert_eq!(restored, file);
    assert_eq!(opened.metadata, metadata(&file));
    assert_eq!(opened.streams, streams);
}

#[test]
fn empty_file_comes_back() {
    let (restored, opened) = restore(&container(b"", &[])).unwrap();
    assert!(restored.is_empty());
    assert!(opened.streams.is_empty());
}

#[test]
fn a_container_delivered_in_pieces_is_opened() {
    let good = container(FILE, &streams());
    let mut file = Vec::new();
    let opened = open(Trickle::new(&good), &mut file).unwrap();
    assert_eq!(file, FILE);
    assert_eq!(opened.streams, streams());
}

#[test]
fn one_changed_byte_anywhere_is_noticed() {
    let good = container(FILE, &streams());
    for at in 0..good.len() {
        for flip in [0x01, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= flip;
            assert!(restore(&bad).is_err(), "byte {at} flipped with {flip:#x}");
        }
    }
}

#[test]
fn a_container_cut_anywhere_is_incomplete() {
    let good = container(FILE, &streams());
    for length in 0..good.len() {
        let result = restore(&good[..length]);
        assert!(
            matches!(result, Err(OpenError::Truncated)),
            "{length}: {result:?}"
        );
    }
}

#[test]
fn bytes_after_the_end_are_refused() {
    let mut long = container(FILE, &streams());
    long.push(0);
    let result = restore(&long);
    assert!(matches!(result, Err(OpenError::TrailingData)), "{result:?}");
}

#[test]
fn a_file_with_another_digest_is_refused_even_with_right_checks() {
    let mut bad = container(FILE, &[]);
    let content = bad.len() - 32 - FILE.len();
    bad[content] ^= 1;
    rehash(&mut bad);
    let result = restore(&bad);
    assert!(matches!(result, Err(OpenError::FileMismatch)), "{result:?}");
}

#[test]
fn lengths_that_promise_more_than_there_is_are_incomplete() {
    let out = container(b"", &[]);
    let metadata_len = u32::from_le_bytes(out[12..16].try_into().unwrap()) as usize;
    let good: serde_json::Value = serde_json::from_slice(&out[56..56 + metadata_len]).unwrap();

    let mut file = good.clone();
    file["metadata"]["size"] = MAX_FILE_BYTES.into();
    let mut stream = good.clone();
    stream["streams"] = serde_json::json!([{"name": "a", "length": MAX_STREAMS_BYTES}]);
    for (json, content_len) in [(file, MAX_FILE_BYTES), (stream, MAX_STREAMS_BYTES as u64)] {
        let lying = with_json(&serde_json::to_vec(&json).unwrap(), content_len);
        let result = restore(&lying);
        assert!(matches!(result, Err(OpenError::Truncated)), "{result:?}");
    }
}

#[test]
fn a_reader_that_fails_is_not_a_damaged_container() {
    let good = container(FILE, &streams());
    // Including the failure in place of the end.
    for cut in 0..=good.len() {
        let result = open(Broken(&good[..cut]), io::sink());
        assert!(
            matches!(result, Err(OpenError::Container(_))),
            "{cut}: {result:?}"
        );
    }
}

#[test]
fn a_full_disk_is_reported_as_such() {
    let good = container(FILE, &[]);
    for room in 0..FILE.len() {
        let result = open(&good[..], Full(room));
        assert!(
            matches!(result, Err(OpenError::Destination(_))),
            "{room}: {result:?}"
        );
    }
}

/// Accepts everything and loses it at the last moment, as a buffered writer may.
struct FailsToFlush;

impl Write for FailsToFlush {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::StorageFull.into())
    }
}

#[test]
fn a_failed_flush_is_not_a_restored_file() {
    let result = open(&container(FILE, &[])[..], FailsToFlush);
    assert!(
        matches!(result, Err(OpenError::Destination(_))),
        "{result:?}"
    );
}
