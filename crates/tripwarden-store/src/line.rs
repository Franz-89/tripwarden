//! A line: `<length of the JSON> <checksum> <JSON>\n`. The JSON holds no newline, so reading
//! can start again at the next line after a damaged one.

use std::io::{self, BufRead, Read};

use sha2::{Digest, Sha256};

/// Longest line, checked before writing and never exceeded in memory while reading.
pub(crate) const MAX_LINE: usize = 8 << 20;

pub(crate) fn encode(json: &str) -> String {
    format!("{} {} {json}\n", json.len(), checksum(json.as_bytes()))
}

/// The JSON of a line given without its newline, `None` when the line is damaged.
pub(crate) fn decode(line: &[u8]) -> Option<&[u8]> {
    let mut parts = line.splitn(3, |&b| b == b' ');
    let length: usize = std::str::from_utf8(parts.next()?).ok()?.parse().ok()?;
    let sum = parts.next()?;
    let json = parts.next()?;
    (json.len() == length && checksum(json).as_bytes() == sum).then_some(json)
}

fn checksum(json: &[u8]) -> String {
    Sha256::digest(json)
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) enum Next {
    /// A line with its newline, `size` bytes long. Unless `short`, it is too long to be one of
    /// ours and was not kept.
    Line {
        size: u64,
        short: bool,
    },
    /// What follows the last newline.
    Tail {
        size: u64,
    },
    End,
}

/// Reads the next line into `buffer`, which never grows beyond [`MAX_LINE`].
pub(crate) fn read(reader: &mut impl BufRead, buffer: &mut Vec<u8>) -> io::Result<Next> {
    buffer.clear();
    let mut size = reader
        .by_ref()
        .take(MAX_LINE as u64)
        .read_until(b'\n', buffer)? as u64;
    if size == 0 {
        return Ok(Next::End);
    }
    if buffer.last() == Some(&b'\n') {
        buffer.pop();
        return Ok(Next::Line { size, short: true });
    }
    let too_long = size == MAX_LINE as u64;
    loop {
        let chunk = if too_long { reader.fill_buf()? } else { &[] };
        if chunk.is_empty() {
            return Ok(Next::Tail { size });
        }
        let newline = chunk.iter().position(|&b| b == b'\n');
        let used = newline.map_or(chunk.len(), |at| at + 1);
        reader.consume(used);
        size = size.saturating_add(used as u64);
        if newline.is_some() {
            buffer.clear();
            return Ok(Next::Line { size, short: false });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, repeat};

    use super::*;

    #[test]
    fn a_line_round_trips_and_any_changed_byte_is_noticed() {
        let line = encode(r#"{"a":1}"#);
        let line = line.trim_end().as_bytes();
        assert_eq!(decode(line), Some(&br#"{"a":1}"#[..]));
        for at in 0..line.len() {
            let mut changed = line.to_vec();
            changed[at] ^= 1;
            assert_eq!(decode(&changed), None, "byte {at}");
        }
        for cut in 0..line.len() {
            assert_eq!(decode(&line[..cut]), None, "cut {cut}");
        }
    }

    #[test]
    fn an_endless_line_is_counted_without_being_kept() {
        let size = 100 << 20;
        let mut reader = BufReader::new(repeat(b'x').take(size));
        let mut buffer = Vec::new();
        let next = read(&mut reader, &mut buffer).unwrap();
        assert!(matches!(next, Next::Tail { size: s } if s == size));
        assert!(buffer.capacity() <= 2 * MAX_LINE);
    }
}
