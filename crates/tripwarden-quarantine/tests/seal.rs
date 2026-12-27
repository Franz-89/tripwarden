mod common;

use std::io;

use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use common::*;
use tripwarden_quarantine::*;

#[test]
fn container_follows_the_documented_layout() {
    let out = container(FILE, &streams());
    assert_eq!(&out[..8], b"TWQUAR\x1a\n");
    assert_eq!(out[8..12], 1u32.to_le_bytes());
    let metadata_len = u32::from_le_bytes(out[12..16].try_into().unwrap()) as usize;
    let mut plain: Vec<u8> = FILE.to_vec();
    plain.extend(streams().iter().flat_map(|s| s.content.clone()));
    assert_eq!(out[16..24], (plain.len() as u64).to_le_bytes());
    assert_eq!(out[24..56], KEY);

    let json: serde_json::Value = serde_json::from_slice(&out[56..56 + metadata_len]).unwrap();
    assert_eq!(json["metadata"]["security"], "0001feff");
    assert_eq!(json["streams"][0]["name"], "Zone.Identifier");
    assert_eq!(json["streams"][0]["length"], 26);

    let content = 88 + metadata_len;
    assert_eq!(
        out[56 + metadata_len..content],
        digest(&out[..56 + metadata_len]).0
    );
    let end = content + plain.len();
    assert_eq!(out.len(), end + 32);
    assert_eq!(out[end..], digest(&out[..end]).0);

    let mut decrypted = out[content..end].to_vec();
    ChaCha20::new(&KEY.into(), &[0; 12].into()).apply_keystream(&mut decrypted);
    assert_eq!(decrypted, plain);
}

#[test]
fn metadata_is_listed_without_reading_the_content() {
    let out = container(FILE, &streams());
    let mut reader = &out[..];
    let listing = read_metadata(&mut reader).unwrap();
    assert_eq!(listing.metadata, metadata(FILE));
    assert_eq!(listing.streams.len(), 2);
    assert_eq!(listing.streams[1].name, "empty");
    assert_eq!(listing.streams[1].length, 0);
    assert_eq!(reader.len(), FILE.len() + 26 + 32);
}

#[test]
fn empty_file_is_sealed() {
    let out = container(b"", &[]);
    assert_eq!(read_metadata(&out[..]).unwrap().metadata.size, 0);
}

#[test]
fn sealed_reports_the_container_length() {
    let mut out = Vec::new();
    let sealed = seal(FILE, &metadata(FILE), &streams(), KEY, &mut out).unwrap();
    assert_eq!(sealed.container_bytes, out.len() as u64);
}

#[test]
fn a_file_that_changed_is_refused() {
    let shorter = &FILE[1..];
    let longer = [FILE, b"!"].concat();
    let mut different = FILE.to_vec();
    different[3] ^= 1;
    for now in [shorter, &longer, &different] {
        let result = seal(now, &metadata(FILE), &[], KEY, io::sink());
        assert!(matches!(result, Err(SealError::Changed)), "{result:?}");
    }
}

#[test]
fn source_and_destination_failures_are_told_apart() {
    let result = seal(Broken(&FILE[..5]), &metadata(FILE), &[], KEY, io::sink());
    assert!(matches!(result, Err(SealError::Source(_))), "{result:?}");
    // The source also fails when it is asked whether anything follows the declared size.
    let result = seal(Broken(FILE), &metadata(FILE), &[], KEY, io::sink());
    assert!(matches!(result, Err(SealError::Source(_))), "{result:?}");

    let whole = container(FILE, &streams()).len();
    for room in 0..whole {
        let result = seal(FILE, &metadata(FILE), &streams(), KEY, Full(room));
        assert!(
            matches!(result, Err(SealError::Destination(_))),
            "{result:?}"
        );
    }
}

#[test]
fn short_and_interrupted_reads_are_completed() {
    let mut out = Vec::new();
    seal(
        Trickle::new(FILE),
        &metadata(FILE),
        &streams(),
        KEY,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, container(FILE, &streams()));
}

fn refused(metadata: &Metadata, streams: &[Stream]) -> Invalid {
    let mut out = Vec::new();
    match seal(io::empty(), metadata, streams, KEY, &mut out) {
        Err(SealError::Invalid(reason)) => {
            assert!(out.is_empty(), "nothing is written for refused metadata");
            reason
        }
        other => panic!("accepted: {other:?}"),
    }
}

fn named(name: &str, length: usize) -> Stream {
    Stream {
        name: name.into(),
        content: vec![0; length],
    }
}

#[test]
fn what_cannot_be_restored_or_exceeds_a_limit_is_refused() {
    let base = metadata(b"");

    let mut m = base.clone();
    m.path.lossy = true;
    assert_eq!(refused(&m, &[]), Invalid::LossyPath);

    let mut m = base.clone();
    m.security = vec![0; MAX_SECURITY_BYTES + 1];
    assert_eq!(refused(&m, &[]), Invalid::SecurityTooLong);

    let mut m = base.clone();
    m.size = MAX_FILE_BYTES + 1;
    assert_eq!(refused(&m, &[]), Invalid::FileTooLarge);

    let mut m = base.clone();
    m.path.text = "a".repeat(MAX_METADATA_BYTES);
    assert_eq!(refused(&m, &[]), Invalid::MetadataTooLong);

    let many: Vec<Stream> = (0..=MAX_STREAMS)
        .map(|i| named(&i.to_string(), 0))
        .collect();
    assert_eq!(refused(&base, &many), Invalid::TooManyStreams);

    let big = [named("a", MAX_STREAMS_BYTES), named("b", 1)];
    assert_eq!(refused(&base, &big), Invalid::StreamsTooLong);

    for name in ["", "a:b", r"a\b", "a/b", "a\0", &"x".repeat(256)] {
        assert_eq!(
            refused(&base, &[named(name, 0)]),
            Invalid::StreamName,
            "{name:?}"
        );
    }
}

#[test]
fn limits_themselves_are_accepted() {
    let mut m = metadata(FILE);
    m.security = vec![0xaa; MAX_SECURITY_BYTES];
    let mut streams: Vec<Stream> = (1..MAX_STREAMS).map(|i| named(&i.to_string(), 0)).collect();
    streams.push(named(&"x".repeat(255), MAX_STREAMS_BYTES));
    let mut out = Vec::new();
    seal(FILE, &m, &streams, KEY, &mut out).unwrap();
    assert_eq!(read_metadata(&out[..]).unwrap().streams.len(), MAX_STREAMS);

    // A 4 GiB file passes the checks and is then missed by the empty source.
    m.size = MAX_FILE_BYTES;
    let result = seal(io::empty(), &m, &[], KEY, io::sink());
    assert!(matches!(result, Err(SealError::Changed)), "{result:?}");
}

/// The standard antivirus test string, put together only while the test runs.
fn eicar() -> Vec<u8> {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-",
        "ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

#[test]
fn eicar_does_not_appear_in_the_container() {
    let eicar = eicar();
    assert_eq!(eicar.len(), 68);
    let stream = Stream {
        name: "payload".into(),
        content: eicar.clone(),
    };
    let out = container(&eicar, &[stream]);
    // Not even a fragment of it.
    for piece in eicar.windows(8) {
        assert!(!out.windows(8).any(|w| w == piece));
    }
    // And it is really in there.
    let mut restored = Vec::new();
    let opened = open(&out[..], &mut restored).unwrap();
    assert_eq!(restored, eicar);
    assert_eq!(opened.streams[0].content, eicar);
}

#[test]
fn a_damaged_beginning_is_not_listed() {
    let good = container(FILE, &streams());
    let beginning = good.len() - FILE.len() - 26 - 32;
    for at in 0..beginning {
        let mut bad = good.clone();
        bad[at] ^= 1;
        // Flipping the key changes no length: only the check can notice it.
        assert!(read_metadata(&bad[..]).is_err(), "byte {at}");
        assert!(
            matches!(read_metadata(&good[..at]), Err(OpenError::Truncated)),
            "length {at}"
        );
    }
}

#[test]
fn unknown_magic_and_version_are_told_apart() {
    let mut bad = container(FILE, &[]);
    bad[0] = b'M';
    assert!(matches!(
        read_metadata(&bad[..]),
        Err(OpenError::NotAContainer)
    ));
    let mut newer = container(FILE, &[]);
    newer[8] = 2;
    rehash(&mut newer);
    assert!(matches!(
        read_metadata(&newer[..]),
        Err(OpenError::UnsupportedVersion(2))
    ));
}

fn invalid(container: &[u8]) -> Invalid {
    match read_metadata(container) {
        Err(OpenError::Invalid(reason)) => reason,
        other => panic!("not refused as invalid: {other:?}"),
    }
}

#[test]
fn false_lengths_are_refused_by_the_limits() {
    let good = container(FILE, &streams());

    for claimed in [u32::MAX, MAX_METADATA_BYTES as u32 + 1] {
        let mut bad = good.clone();
        bad[12..16].copy_from_slice(&claimed.to_le_bytes());
        assert_eq!(invalid(&bad), Invalid::MetadataTooLong);
    }
    // Within the limit but beyond the end: nothing of that size is waiting.
    let mut bad = good.clone();
    bad[12..16].copy_from_slice(&(MAX_METADATA_BYTES as u32).to_le_bytes());
    assert!(matches!(read_metadata(&bad[..]), Err(OpenError::Truncated)));

    for claimed in [
        0,
        (FILE.len() + 25) as u64,
        (FILE.len() + 27) as u64,
        u64::MAX,
    ] {
        let mut bad = good.clone();
        bad[16..24].copy_from_slice(&claimed.to_le_bytes());
        rehash(&mut bad);
        assert_eq!(invalid(&bad), Invalid::ContentLength, "{claimed}");
    }
}

#[test]
fn hostile_metadata_is_refused_even_with_right_checks() {
    let out = container(b"", &[]);
    let metadata_len = u32::from_le_bytes(out[12..16].try_into().unwrap()) as usize;
    let good: serde_json::Value = serde_json::from_slice(&out[56..56 + metadata_len]).unwrap();
    let patched = |change: fn(&mut serde_json::Value), content_len: u64| {
        let mut json = good.clone();
        change(&mut json);
        invalid(&with_json(&serde_json::to_vec(&json).unwrap(), content_len))
    };
    assert_eq!(
        patched(|j| j["metadata"]["size"] = u64::MAX.into(), 0),
        Invalid::FileTooLarge
    );
    assert_eq!(
        patched(|j| j["metadata"]["path"]["lossy"] = true.into(), 0),
        Invalid::LossyPath
    );
    assert_eq!(
        patched(
            |j| j["streams"] = serde_json::json!([{"name": "a", "length": u64::MAX}]),
            0
        ),
        Invalid::StreamsTooLong
    );
    assert_eq!(
        patched(
            |j| j["streams"] = serde_json::json!([{"name": "..\\a", "length": 0}]),
            0
        ),
        Invalid::StreamName
    );
    assert_eq!(
        patched(|j| j["metadata"]["security"] = "0".into(), 0),
        Invalid::Syntax
    );
    assert_eq!(
        patched(|j| j["metadata"]["security"] = "zz".into(), 0),
        Invalid::Syntax
    );
    assert_eq!(
        patched(|j| j["metadata"]["security"] = "é".into(), 0),
        Invalid::Syntax
    );
    assert_eq!(invalid(&with_json(b"not json", 0)), Invalid::Syntax);
    assert_eq!(invalid(&with_json(&[b'['; 100_000], 0)), Invalid::Syntax);
}

#[test]
fn a_failing_container_reader_is_not_a_damaged_container() {
    let good = container(FILE, &[]);
    for cut in [0, 10, 60] {
        let result = read_metadata(Broken(&good[..cut]));
        assert!(matches!(result, Err(OpenError::Container(_))), "{result:?}");
    }
    assert!(read_metadata(Trickle::new(&good)).is_ok());
}
