//! One file of the store, open for appending and for reading lines back.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::index::Place;
use crate::line;
use crate::record::{Entry, Record, VERSION};

pub(crate) fn path(dir: &Path, generation: u64) -> PathBuf {
    dir.join(format!("store-{generation}.log"))
}

pub(crate) fn encode(entry: &Entry) -> Result<String, Error> {
    let json = serde_json::to_string(entry).map_err(io::Error::from)?;
    let line = line::encode(&json);
    if line.len() > line::MAX_LINE {
        return Err(Error::TooLarge);
    }
    Ok(line)
}

pub(crate) fn header(revision: u64, id: u64) -> Result<String, Error> {
    encode(&Entry {
        revision,
        id,
        record: Record::Header { version: VERSION },
    })
}

pub(crate) struct Journal {
    pub file: File,
    pub len: u64,
    /// What the file holds is in doubt: a sync failed, or a failed write left bytes that
    /// could not be removed and appending after them would join two lines.
    pub broken: bool,
}

impl Journal {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let len = file.metadata()?.len();
        Ok(Self {
            file,
            len,
            broken: false,
        })
    }

    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        Ok(Self {
            file,
            len: 0,
            broken: false,
        })
    }

    /// Appends whole lines, or nothing. `durable` waits for the disk before returning.
    pub fn append(&mut self, lines: &str, durable: bool) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        let written = self
            .file
            .seek(SeekFrom::Start(self.len))
            .and_then(|_| write(&mut self.file, lines.as_bytes()));
        if let Err(error) = written {
            self.broken = self.file.set_len(self.len).is_err();
            return Err(error.into());
        }
        if durable && let Err(error) = self.sync() {
            // The line is not saved: whoever reads the file must not find it.
            let _ = self.file.set_len(self.len);
            return Err(error);
        }
        self.len += lines.len() as u64;
        Ok(())
    }

    /// Puts a line where an interrupted one begins. It is written over those bytes before the
    /// rest is cut off, so that a failure, or a full disk, leaves an incomplete line that the
    /// next opening still sees.
    pub fn replace_tail(&mut self, start: u64, line: &str) -> Result<(), Error> {
        self.file.seek(SeekFrom::Start(start))?;
        write(&mut self.file, line.as_bytes())?;
        self.truncate(start + line.len() as u64)?;
        self.sync()
    }

    /// Reads one line again, checking that it is still what was written.
    pub fn read(&self, place: Place) -> Result<Record, Error> {
        let mut bytes = vec![0; place.len];
        let mut file = &self.file;
        file.seek(SeekFrom::Start(place.offset))?;
        file.read_exact(&mut bytes).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                Error::Damaged
            } else {
                Error::Io(error)
            }
        })?;
        bytes
            .strip_suffix(b"\n")
            .and_then(line::decode)
            .and_then(|json| serde_json::from_slice::<Entry>(json).ok())
            .map(|entry| entry.record)
            .ok_or(Error::Damaged)
    }

    pub fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)?;
        self.len = len;
        Ok(())
    }

    /// A failed sync may have dropped the data while the next one reports success, so after
    /// it nothing more is written or declared saved.
    pub fn sync(&mut self) -> Result<(), Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        sync_data(&self.file).map_err(|error| {
            self.broken = true;
            error.into()
        })
    }
}

/// Makes a created or deleted name durable where folders can be opened; elsewhere the call
/// fails and there is nothing to do.
pub(crate) fn sync_folder(dir: &Path) {
    #[cfg(test)]
    if NO_DISK.get() {
        return;
    }
    if let Ok(folder) = File::open(dir) {
        let _ = folder.sync_all();
    }
}

fn write(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    // Tests stand in for a full disk: only that many bytes still fit.
    #[cfg(test)]
    {
        let left = SPACE.get();
        if bytes.len() > left {
            file.write_all(bytes.get(..left).unwrap_or_default())?;
            SPACE.set(0);
            return Err(io::ErrorKind::StorageFull.into());
        }
        SPACE.set(left - bytes.len());
    }
    file.write_all(bytes)
}

#[cfg(test)]
thread_local! {
    pub(crate) static SPACE: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(crate) static SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    /// Set by tests that open thousands of cut files: waiting for the disk each time takes
    /// minutes on a busy PC and proves nothing, since they read the files back from the system.
    pub(crate) static NO_DISK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn sync_data(file: &File) -> io::Result<()> {
    // Tests stand in for a failing disk: one sync fails, after that many that work.
    #[cfg(test)]
    {
        let left = SYNCS.get();
        SYNCS.set(match left {
            0 | usize::MAX => usize::MAX,
            _ => left - 1,
        });
        if left == 0 {
            return Err(io::Error::other("sync failed"));
        }
        if NO_DISK.get() {
            return Ok(());
        }
    }
    file.sync_data()
}
