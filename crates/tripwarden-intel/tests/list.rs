mod common;

use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use common::{Folder, fake, repeat_header, text};
use tripwarden_core::Timestamp;
use tripwarden_intel::{Built, HashIndex, ListError, build_index};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// 2026-12-27 10:20:30.456 UTC.
const CREATED: Timestamp = Timestamp(1_798_366_830_456);

fn build(folder: &Folder, list: impl AsRef<[u8]>) -> Result<Built, ListError> {
    build_index(Cursor::new(list.as_ref()), folder.path(), CREATED)
}

/// Builds from a list that must be rejected, and checks that nothing is left behind.
fn rejected(list: impl AsRef<[u8]>) -> ListError {
    let folder = Folder::new();
    let error = build(&folder, list).unwrap_err();
    assert_eq!(folder.files(), Vec::<String>::new());
    error
}

fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, content) in entries {
        writer.start_file(*name, options).unwrap();
        writer.write_all(content).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn reads_every_accepted_line_form() {
    let folder = Folder::new();
    let list = format!(
        "\u{feff}################\r\n# {}\r\n\r\n   \r\n{}\r\n{}\n  \"{}\"  \r\n\" {} \"\n{}",
        "x".repeat(1000),
        fake(1),
        fake(2).to_string().to_uppercase(),
        fake(3),
        fake(4),
        fake(5),
    );
    let built = build(&folder, list).unwrap();
    assert_eq!((built.count, built.skipped, built.duplicates), (5, 0, 0));
    let index = HashIndex::open(&built.path).unwrap();
    for i in 1..=5 {
        assert!(index.contains(&fake(i)).unwrap());
    }
    assert!(!index.contains(&fake(6)).unwrap());
}

#[test]
fn a_byte_order_mark_may_precede_the_first_hash() {
    let folder = Folder::new();
    let built = build(&folder, format!("\u{feff}{}\n", fake(1))).unwrap();
    assert_eq!((built.count, built.skipped), (1, 0));
}

#[test]
fn names_the_index_after_the_creation_time_and_leaves_no_other_file() {
    let folder = Folder::new();
    let first = build(&folder, text(0..10)).unwrap();
    let second = build(&folder, text(0..10)).unwrap();
    assert_eq!(
        first.path,
        folder.path().join("malware-20261227-102030456.twidx")
    );
    assert_eq!(
        folder.files(),
        [
            "malware-20261227-102030456.twidx",
            "malware-20261227-102030457.twidx"
        ]
    );
    let index = HashIndex::open(&second.path).unwrap();
    assert_eq!(index.created(), CREATED);
}

#[test]
fn any_creation_time_gives_a_name() {
    for millis in [i64::MIN, -1, 0, i64::MAX] {
        let folder = Folder::new();
        let built = build_index(Cursor::new(text(0..1)), folder.path(), Timestamp(millis)).unwrap();
        assert_eq!(
            HashIndex::open(&built.path).unwrap().created(),
            Timestamp(millis)
        );
    }
    let folder = Folder::new();
    let built = build_index(Cursor::new(text(0..1)), folder.path(), Timestamp(-1)).unwrap();
    assert!(built.path.ends_with("malware-19691231-235959999.twidx"));
}

#[test]
fn duplicates_are_stored_once_and_counted() {
    let folder = Folder::new();
    let built = build(&folder, text((0..100).chain(0..40))).unwrap();
    assert_eq!((built.count, built.duplicates), (100, 40));
}

#[test]
fn an_empty_list_is_rejected() {
    for list in ["", "\n\r\n", "# only a comment\n"] {
        assert!(matches!(rejected(list), ListError::Empty), "{list:?}");
    }
    assert!(matches!(
        rejected(zip_of(&[("a.txt", b"")])),
        ListError::Empty
    ));
}

#[test]
fn a_file_of_other_content_is_not_a_list() {
    for list in [
        &b"<html>\n<body>Error</body>\n</html>\n"[..],
        b"\xff\xfe\x00\x01",
        b"{\"e\":1}",
    ] {
        assert!(matches!(rejected(list), ListError::NotAList), "{list:?}");
    }
}

#[test]
fn a_list_ending_inside_a_hash_is_truncated() {
    let mut list = text(0..200);
    list.truncate(list.len() - 20);
    assert!(matches!(rejected(&list), ListError::Truncated));
    assert!(matches!(
        rejected(format!("{}\n\"abc", fake(1))),
        ListError::Truncated
    ));
    assert!(matches!(rejected("0123"), ListError::Truncated));
}

#[test]
fn a_short_line_followed_by_a_newline_is_only_invalid() {
    let folder = Folder::new();
    let built = build(&folder, format!("{}abc\n", text(0..100))).unwrap();
    assert_eq!((built.count, built.skipped), (100, 1));
}

#[test]
fn invalid_lines_are_skipped_up_to_one_percent() {
    let folder = Folder::new();
    let mut list = text(0..99).into_bytes();
    list.extend_from_slice(b"\xff\xfe not text\n");
    let built = build(&folder, &list).unwrap();
    assert_eq!((built.count, built.skipped), (99, 1));

    list.extend_from_slice(b"another bad line\n");
    assert!(matches!(
        rejected(&list),
        ListError::TooManyInvalidLines {
            invalid: 2,
            valid: 99
        }
    ));
}

#[test]
fn a_line_without_end_is_one_invalid_line() {
    let folder = Folder::new();
    let mut bytes = text(0..100).into_bytes();
    bytes.resize(bytes.len() + (20 << 20), b'a');
    let built = build(&folder, &bytes).unwrap();
    assert_eq!((built.count, built.skipped), (100, 1));
}

#[test]
fn reads_a_zip_with_one_file() {
    let folder = Folder::new();
    let list = text(0..1000);
    let built = build(&folder, zip_of(&[("full.txt", list.as_bytes())])).unwrap();
    assert_eq!(built.count, 1000);
    let index = HashIndex::open(&built.path).unwrap();
    assert!(index.contains(&fake(999)).unwrap());
}

#[test]
fn a_zip_without_exactly_one_file_is_not_a_list() {
    let list = text(0..10);
    let two = zip_of(&[("a", list.as_bytes()), ("b", list.as_bytes())]);
    assert!(matches!(rejected(two), ListError::NotAList));
    assert!(matches!(rejected(zip_of(&[])), ListError::NotAList));
}

/// The zip library keeps one entry per name, so repeated names must be counted before it.
#[test]
fn repeated_names_count_as_entries() {
    let zip = zip_of(&[("full.txt", text(0..10).as_bytes())]);
    assert!(build(&Folder::new(), repeat_header(&zip, 1, 1)).is_ok());
    assert!(matches!(
        rejected(repeat_header(&zip, 2, 2)),
        ListError::NotAList
    ));
}

#[test]
fn an_entry_count_that_disagrees_with_the_directory_is_rejected() {
    let zip = zip_of(&[("full.txt", text(0..10).as_bytes())]);
    for (copies, declared) in [(2, 1), (1, 2), (1, 0), (1, u16::MAX)] {
        let error = rejected(repeat_header(&zip, copies, declared));
        assert!(
            matches!(error, ListError::NotAList),
            "{copies} {declared}: {error:?}"
        );
    }
}

/// Readers of zips differ in which of two end records they believe.
#[test]
fn a_comment_holding_an_end_record_is_rejected() {
    let zip = zip_of(&[("full.txt", text(0..10).as_bytes())]);
    let commented = |comment: &[u8]| {
        let mut zip = zip.clone();
        let length = zip.len() - 2;
        zip[length..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
        zip.extend_from_slice(comment);
        zip
    };
    assert!(build(&Folder::new(), commented(b"made today")).is_ok());

    // One that stops short of the end, so the zip library would go on to the real one, and one
    // that reaches it and declares many entries.
    let mut fake_record = b"PK\x05\x06".to_vec();
    fake_record.resize(22, 0);
    rejected(commented(&[&fake_record[..], b"more"].concat()));
    fake_record[8..12].copy_from_slice(&[0xfe, 0xff, 0xfe, 0xff]);
    rejected(commented(&fake_record));
}

/// The zip with ZIP64 end records, as some writers add whatever the size.
fn zip64_of(zip: &[u8], declared: u64) -> Vec<u8> {
    let end = zip.len() - 22;
    let word = |at: usize| u32::from_le_bytes(zip[end + at..end + at + 4].try_into().unwrap());
    let mut out = zip[..end].to_vec();
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&[45, 0, 45, 0]);
    out.extend_from_slice(&[0; 8]);
    for value in [declared, declared, u64::from(word(12)), u64::from(word(16))] {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(end as u64).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let mut record = zip[end..].to_vec();
    record[8..12].fill(0xff);
    out.extend(record);
    out
}

#[test]
fn zip64_end_records_are_read_and_checked() {
    let zip = zip_of(&[("full.txt", text(0..10).as_bytes())]);
    assert_eq!(build(&Folder::new(), zip64_of(&zip, 1)).unwrap().count, 10);
    for declared in [0, 2, u64::MAX] {
        assert!(matches!(
            rejected(zip64_of(&zip, declared)),
            ListError::NotAList
        ));
    }
}

#[test]
fn a_cut_or_damaged_zip_is_rejected() {
    let zip = zip_of(&[("full.txt", text(0..2000).as_bytes())]);
    for length in [4, 30, zip.len() / 2, zip.len() - 1] {
        assert!(
            matches!(rejected(&zip[..length]), ListError::Truncated),
            "{length}"
        );
    }
    // Flip bytes all over the compressed data and the headers: never a panic, never an index.
    for position in (40..zip.len() - 200).step_by(997) {
        let mut damaged = zip.clone();
        for byte in &mut damaged[position..position + 8] {
            *byte ^= 0x5a;
        }
        let error = rejected(damaged);
        assert!(
            !matches!(error, ListError::Io(_) | ListError::Empty),
            "{position}: {error:?}"
        );
    }
}

#[test]
fn a_zip_header_that_lies_about_the_size_does_not_matter() {
    let mut zip = zip_of(&[("full.txt", text(0..2000).as_bytes())]);
    let directory = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    zip[directory + 24..directory + 28].copy_from_slice(&10u32.to_le_bytes());
    let folder = Folder::new();
    match build(&folder, &zip) {
        Ok(built) => assert_eq!(built.count, 2000),
        Err(_) => assert_eq!(folder.files(), Vec::<String>::new()),
    }
}

/// Serves `text` and then fails.
struct Failing(Cursor<Vec<u8>>);

impl Read for Failing {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buffer)? {
            0 => Err(io::ErrorKind::PermissionDenied.into()),
            read => Ok(read),
        }
    }
}

impl Seek for Failing {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.0.seek(position)
    }
}

#[test]
fn an_error_midway_removes_the_temporary_files() {
    let folder = Folder::new();
    let source = Failing(Cursor::new(text(0..1000).into_bytes()));
    let error = build_index(source, folder.path(), CREATED).unwrap_err();
    assert!(matches!(error, ListError::Io(e) if e.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(folder.files(), Vec::<String>::new());
}

#[test]
fn a_missing_folder_is_an_io_error() {
    let folder = Folder::new();
    let missing = folder.path().join("missing");
    let error = build_index(Cursor::new(text(0..1)), &missing, CREATED).unwrap_err();
    assert!(matches!(error, ListError::Io(_)));
}

#[test]
fn a_list_crowding_one_part_of_the_range_is_rejected() {
    // Numbers this small all start with the same bits.
    let numbers = |count: u32| -> String { (0..count).map(|i| format!("{i:064x}\n")).collect() };
    assert_eq!(
        build(&Folder::new(), numbers(1 << 17)).unwrap().count,
        1 << 17
    );
    let error = rejected(numbers((1 << 17) + 1));
    assert!(matches!(error, ListError::Unbalanced), "{error:?}");
}
