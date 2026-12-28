use std::fmt;
use std::io;

/// Why an operation could not be done. The store is unchanged.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Written by a newer Tripwarden: nothing was modified.
    NewerVersion {
        version: u32,
    },
    /// Nothing that may be removed is left to make room.
    Full(Limit),
    UnknownFinding(u64),
    /// The content asked for can no longer be read from the disk.
    Damaged,
    /// An operation does not fit in one line.
    TooLarge,
    /// No unused number is left.
    Exhausted,
    /// The file is still of an older version, because it could not be converted: it is only
    /// read until [`Store::convert`](crate::Store::convert) succeeds.
    NotConverted,
    /// An earlier sync failed, or a failed write could not be undone: reopen the store before
    /// writing again.
    Broken,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "cannot access the store: {error}"),
            Self::NewerVersion { version } => {
                write!(f, "the store has the newer format version {version}")
            }
            Self::Full(limit) => write!(f, "the store holds no more {limit}"),
            Self::UnknownFinding(id) => write!(f, "there is no finding {id}"),
            Self::Damaged => f.write_str("the content cannot be read from the store any more"),
            Self::TooLarge => f.write_str("too large for the store"),
            Self::Exhausted => f.write_str("the store has no unused number left"),
            Self::NotConverted => {
                f.write_str("the store is of an older version and could not be converted yet")
            }
            Self::Broken => f.write_str("the store must be reopened before writing again"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// What the store holds a limited number of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Findings,
    Ignored,
    Steps,
}

impl fmt::Display for Limit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Findings => "open findings",
            Self::Ignored => "ignored items",
            Self::Steps => "steps of actions",
        })
    }
}

/// Something that was found wrong and dealt with: the store is usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The last write was interrupted: its bytes were removed.
    IncompleteLine { bytes: u64 },
    /// A line that cannot be read was skipped.
    DamagedLine { offset: u64 },
    /// A file that may hold content found nowhere else was set aside under this name instead
    /// of being deleted.
    Preserved { file: String },
    /// The file is too long but could not be rewritten: nothing is lost, it is tried again.
    NotRewritten { kind: std::io::ErrorKind },
    /// An old file could not be deleted: it is tried again at the next opening.
    NotRemoved { file: String },
}
