//! Checks the end of a zip before the zip library opens it. The library loads the whole directory,
//! one allocation for every entry, before it can say how many there are, and it keeps only one of
//! the entries that share a name. So the only shape accepted is checked here by hand: one end
//! record, declaring one entry, over a directory that holds exactly that entry.

use std::io::{Read, Seek, SeekFrom};

use crate::list::{ListError, stream_error};

const END_LEN: usize = 22;
const LOCATOR_LEN: usize = 20;
const END64_LEN: usize = 56;
const HEADER_LEN: usize = 46;
/// How far from the end the zip library looks for an end record: the record, its signature once
/// more and the longest comment.
const SEARCHED: u64 = 65_558;

/// Refuses, with memory bounded, a zip whose directory is not a single entry.
pub(crate) fn check_one_entry(source: &mut (impl Read + Seek)) -> Result<(), ListError> {
    let length = source.seek(SeekFrom::End(0)).map_err(stream_error)?;
    let start = length.saturating_sub(SEARCHED);
    source.seek(SeekFrom::Start(start)).map_err(stream_error)?;
    let mut tail = Vec::new();
    source
        .take(SEARCHED)
        .read_to_end(&mut tail)
        .map_err(stream_error)?;

    let mut records = tail
        .windows(4)
        .enumerate()
        .filter(|(_, window)| *window == b"PK\x05\x06");
    let Some((at, _)) = records.next() else {
        return Err(ListError::Truncated);
    };
    // With a second one, for instance inside the comment, which of the two counts would depend on
    // who reads the zip.
    if records.next().is_some() {
        return Err(ListError::NotAList);
    }
    let end = tail.get(at..).unwrap_or_default();
    if end.len() < END_LEN || end.len() as u64 != END_LEN as u64 + field(end, 20, 2) {
        return Err(ListError::Truncated);
    }
    let end_at = start + at as u64;

    // Disk numbers, entries on this disk and in all, size and offset of the directory.
    let mut values = [
        field(end, 4, 2),
        field(end, 6, 2),
        field(end, 8, 2),
        field(end, 10, 2),
        field(end, 12, 4),
        field(end, 16, 4),
    ];
    let mut directory_end = end_at;
    if let Some(locator_at) = end_at.checked_sub(LOCATOR_LEN as u64) {
        let locator: [u8; LOCATOR_LEN] = read_at(source, locator_at)?;
        if locator.starts_with(b"PK\x06\x07") {
            // ZIP64: its record must be the one just before the locator, without extra data.
            let at = field(&locator, 8, 8);
            if at.checked_add(END64_LEN as u64) != Some(locator_at) {
                return Err(ListError::NotAList);
            }
            let end64: [u8; END64_LEN] = read_at(source, at)?;
            if !end64.starts_with(b"PK\x06\x06") || field(&end64, 4, 8) != END64_LEN as u64 - 12 {
                return Err(ListError::NotAList);
            }
            let wide = [
                field(&end64, 16, 4),
                field(&end64, 20, 4),
                field(&end64, 24, 8),
                field(&end64, 32, 8),
                field(&end64, 40, 8),
                field(&end64, 48, 8),
            ];
            let sentinels = [0xffff, 0xffff, 0xffff, 0xffff, 0xffff_ffff, 0xffff_ffff];
            for ((value, wide), sentinel) in values.iter_mut().zip(wide).zip(sentinels) {
                if *value != sentinel && *value != wide {
                    return Err(ListError::NotAList);
                }
                *value = wide;
            }
            directory_end = at;
        }
    }

    let [disk, directory_disk, on_disk, entries, size, offset] = values;
    if (disk, directory_disk, on_disk, entries) != (0, 0, 1, 1)
        || offset.checked_add(size) != Some(directory_end)
        || size < HEADER_LEN as u64
    {
        return Err(ListError::NotAList);
    }
    let header: [u8; HEADER_LEN] = read_at(source, offset)?;
    // The name, the extra field and the comment follow the header.
    let held =
        HEADER_LEN as u64 + field(&header, 28, 2) + field(&header, 30, 2) + field(&header, 32, 2);
    if !header.starts_with(b"PK\x01\x02") || held != size {
        return Err(ListError::NotAList);
    }
    Ok(())
}

fn read_at<const N: usize>(
    source: &mut (impl Read + Seek),
    position: u64,
) -> Result<[u8; N], ListError> {
    let mut bytes = [0; N];
    source
        .seek(SeekFrom::Start(position))
        .and_then(|_| source.read_exact(&mut bytes))
        .map_err(stream_error)?;
    Ok(bytes)
}

/// The little endian number of `length` bytes at `at`; bytes past the end count as zero.
fn field(bytes: &[u8], at: usize, length: usize) -> u64 {
    bytes
        .iter()
        .skip(at)
        .take(length)
        .rev()
        .fold(0, |value, &byte| value << 8 | u64::from(byte))
}
