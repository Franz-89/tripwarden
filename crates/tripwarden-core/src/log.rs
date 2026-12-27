//! Versioned JSON Lines reader and writer for Tripwarden event logs.

use std::fmt;
use std::io::{self, BufRead, Read, Write};

use serde::{Deserialize, Serialize};

use crate::event::Event;

/// Current version written in the event log header (`{"tripwarden_events":1}`).
pub const FORMAT_VERSION: u32 = 1;

/// Longest line the reader accepts, so that a broken or hostile file cannot exhaust memory.
pub const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Header {
    tripwarden_events: u32,
}

/// Error returned when reading a Tripwarden event log fails, with 1-based line numbers.
#[derive(Debug)]
pub enum LogError {
    Empty,
    InvalidHeader(String),
    UnsupportedVersion {
        found: u32,
        supported: u32,
    },
    LineTooLong {
        line: usize,
    },
    InvalidEvent {
        line: usize,
        source: serde_json::Error,
    },
    Io {
        line: usize,
        source: io::Error,
    },
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("event log is empty"),
            Self::InvalidHeader(msg) => write!(f, "line 1: invalid event log header: {msg}"),
            Self::UnsupportedVersion { found, supported } => {
                write!(
                    f,
                    "unsupported event log version {found} (supported: {supported})"
                )
            }
            Self::LineTooLong { line } => {
                write!(f, "line {line}: longer than {MAX_LINE_BYTES} bytes")
            }
            Self::InvalidEvent { line, source } => {
                write!(f, "line {line}: invalid event: {source}")
            }
            Self::Io { line, source } => write!(f, "line {line}: {source}"),
        }
    }
}

impl std::error::Error for LogError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidEvent { source, .. } => Some(source),
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Writes the versioned header line (`{"tripwarden_events":1}\n`).
pub fn write_header(out: &mut impl Write) -> io::Result<()> {
    serde_json::to_writer(
        &mut *out,
        &Header {
            tripwarden_events: FORMAT_VERSION,
        },
    )
    .map_err(io::Error::other)?;
    out.write_all(b"\n")
}

/// Serializes one [`Event`] as a single JSON line.
pub fn write_event(out: &mut impl Write, event: &Event) -> io::Result<()> {
    serde_json::to_writer(&mut *out, event).map_err(io::Error::other)?;
    out.write_all(b"\n")
}

/// Validates the header and returns an iterator over events; corrupt lines yield `Err` with line
/// number. After a read error or an overlong line the iterator ends.
pub fn read_events(
    mut input: impl BufRead,
) -> Result<impl Iterator<Item = Result<Event, LogError>>, LogError> {
    let mut buf = Vec::new();
    if !read_line(&mut input, &mut buf, 1)? {
        return Err(LogError::Empty);
    }
    let header: Header =
        serde_json::from_slice(&buf).map_err(|err| LogError::InvalidHeader(err.to_string()))?;
    if header.tripwarden_events != FORMAT_VERSION {
        return Err(LogError::UnsupportedVersion {
            found: header.tripwarden_events,
            supported: FORMAT_VERSION,
        });
    }
    Ok(EventReader {
        input,
        buf,
        line: 1,
        failed: false,
    })
}

/// Reads one line into `buf`; `false` at the end of the input.
fn read_line(input: &mut impl BufRead, buf: &mut Vec<u8>, line: usize) -> Result<bool, LogError> {
    buf.clear();
    let read = input
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|source| LogError::Io { line, source })?;
    if read > MAX_LINE_BYTES {
        return Err(LogError::LineTooLong { line });
    }
    Ok(read > 0)
}

struct EventReader<R> {
    input: R,
    buf: Vec<u8>,
    line: usize,
    failed: bool,
}

impl<R: BufRead> Iterator for EventReader<R> {
    type Item = Result<Event, LogError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        self.line += 1;
        match read_line(&mut self.input, &mut self.buf, self.line) {
            Ok(false) => None,
            Ok(true) => {
                Some(
                    serde_json::from_slice(&self.buf).map_err(|source| LogError::InvalidEvent {
                        line: self.line,
                        source,
                    }),
                )
            }
            Err(err) => {
                self.failed = true;
                Some(Err(err))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventKind, ProcessKey, Timestamp};

    #[test]
    fn writes_and_reads_back_events() {
        let mut buf = Vec::new();
        write_header(&mut buf).unwrap();
        let events = [
            Event {
                at: Timestamp(1_700_000_000_000),
                kind: EventKind::ProcessEnded {
                    process: ProcessKey {
                        pid: 12,
                        started: Timestamp(1_699_999_999_000),
                    },
                },
            },
            Event {
                at: Timestamp(1_700_000_001_000),
                kind: EventKind::EventsLost { count: 3 },
            },
        ];
        for event in &events {
            write_event(&mut buf, event).unwrap();
        }
        assert!(buf.starts_with(b"{\"tripwarden_events\":1}\n"));
        let read: Vec<Event> = read_events(buf.as_slice())
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(read, events);
    }

    #[test]
    fn rejects_empty_future_version_and_corrupt_line() {
        assert!(matches!(read_events(&[][..]).err(), Some(LogError::Empty)));

        let err = read_events(br#"{"tripwarden_events":2}"#.as_slice())
            .err()
            .unwrap();
        assert!(matches!(
            err,
            LogError::UnsupportedVersion {
                found: 2,
                supported: 1
            }
        ));
        assert!(err.to_string().contains('2') && err.to_string().contains('1'));

        let input = concat!(
            "{\"tripwarden_events\":1}\n",
            "{\"at\":1700000000000,\"kind\":{\"type\":\"events_lost\",\"count\":1}}\n",
            "{not valid json}\n",
        );
        let mut iter = read_events(input.as_bytes()).unwrap();
        assert!(iter.next().unwrap().is_ok());
        let err = iter.next().unwrap().unwrap_err();
        assert!(matches!(err, LogError::InvalidEvent { line: 3, .. }));
        assert!(err.to_string().contains("line 3"));
    }

    #[test]
    fn rejects_a_truncated_last_line_and_an_endless_line() {
        let mut log = b"{\"tripwarden_events\":1}\n".to_vec();
        log.extend_from_slice(b"{\"at\":1700000000000,\"kind\":{\"type\":\"events_lost\",\"cou");
        let mut events = read_events(log.as_slice()).unwrap();
        assert!(matches!(
            events.next(),
            Some(Err(LogError::InvalidEvent { line: 2, .. }))
        ));

        let mut log = b"{\"tripwarden_events\":1}\n".to_vec();
        log.resize(log.len() + MAX_LINE_BYTES + 100, b' ');
        let mut events = read_events(log.as_slice()).unwrap();
        assert!(matches!(
            events.next(),
            Some(Err(LogError::LineTooLong { line: 2 }))
        ));
        // The rest of the line must not be read as further events.
        assert!(events.next().is_none());

        let header = vec![b' '; MAX_LINE_BYTES + 100];
        assert!(matches!(
            read_events(header.as_slice()).err(),
            Some(LogError::LineTooLong { line: 1 })
        ));
    }

    #[test]
    fn a_future_header_with_more_fields_reports_its_version() {
        let header = br#"{"tripwarden_events":2,"compression":"none"}"#;
        assert!(matches!(
            read_events(header.as_slice()).err(),
            Some(LogError::UnsupportedVersion { found: 2, .. })
        ));
    }
}
