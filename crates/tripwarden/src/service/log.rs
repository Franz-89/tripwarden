//! The log of the service: one line per entry in the data folder, with one older file kept.
//! It never holds command lines or script texts: no caller gives it an event.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tripwarden_core::Timestamp;

const NAME: &str = "service.log";
const OLD_NAME: &str = "service.old.log";
/// A file that would grow past this becomes the old one.
const MAX_BYTES: u64 = 1 << 20;
/// Longest entry kept.
const MAX_LINE: usize = 2_000;

/// The wall clock.
pub(crate) fn now() -> Timestamp {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_millis()).ok())
        .unwrap_or(0);
    Timestamp(ms)
}

/// `2026-12-28 14:03:07 UTC`.
pub(crate) fn date(at: Timestamp) -> String {
    let seconds = at.0.div_euclid(1000);
    let (day, time) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // The civil calendar from the number of days, counting years from 1 March.
    let shifted = day + 719_468;
    let era = shifted.div_euclid(146_097);
    let in_era = shifted.rem_euclid(146_097);
    let year_of_era = (in_era - in_era / 1460 + in_era / 36_524 - in_era / 146_096) / 365;
    let day_of_year = in_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day_of_month = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day_of_month:02} {:02}:{:02}:{:02} UTC",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

/// Escapes control characters, so that no value can break or repaint the output.
pub(crate) fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            line.extend(c.escape_default());
        } else {
            line.push(c);
        }
    }
    line
}

struct Open {
    file: Option<File>,
    size: u64,
}

pub(crate) struct Log {
    path: PathBuf,
    open: Mutex<Open>,
}

fn append(path: &Path) -> io::Result<Open> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let size = file.metadata()?.len();
    Ok(Open {
        file: Some(file),
        size,
    })
}

impl Log {
    /// The log in `folder`, which must exist.
    pub fn open(folder: &Path) -> io::Result<Self> {
        let path = folder.join(NAME);
        let open = append(&path)?;
        Ok(Self {
            path,
            open: Mutex::new(open),
        })
    }

    /// Adds one entry. A log that cannot be written is not a reason to stop protecting.
    pub fn line(&self, text: &str) {
        let text: String = text.chars().take(MAX_LINE).collect();
        let line = format!("{} {}\n", date(now()), one_line(&text));
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.file.is_none() || open.size.saturating_add(line.len() as u64) > MAX_BYTES {
            let full = open.file.take().is_some();
            // When it cannot be renamed it goes on growing: better than losing what it says.
            if full {
                let _ = std::fs::rename(&self.path, self.path.with_file_name(OLD_NAME));
            }
            match append(&self.path) {
                Ok(new) => *open = new,
                Err(_) => return,
            }
        }
        if let Some(file) = &mut open.file
            && file.write_all(line.as_bytes()).is_ok()
        {
            open.size += line.len() as u64;
        }
    }
}
