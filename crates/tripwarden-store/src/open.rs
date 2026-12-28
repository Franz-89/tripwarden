//! Reading the files left in the folder, choosing the one to continue and repairing it.
//!
//! A rewrite creates the next file and ends its snapshot with a `complete` line: the highest
//! file that has that line holds everything. Without any, the lowest one does, because the
//! others were still being written.

use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::Path;

use crate::error::{Error, Problem};
use crate::file::{self, Journal};
use crate::index::{Index, Place};
use crate::line::{self, Next};
use crate::record::{Entry, Record, VERSION};

/// A file shorter than this without any readable line is a header cut while being written.
const HEADER_BYTES: u64 = 200;

pub(crate) struct Opened {
    pub journal: Journal,
    pub state: Index,
    pub generation: u64,
    /// Lines were skipped: the file must not be deleted when it is replaced.
    pub damaged: bool,
    /// The file is not of this version, or does not say which one it is of.
    pub old_format: bool,
    pub problems: Vec<Problem>,
}

struct Loaded {
    generation: u64,
    version: Option<u32>,
    state: Index,
    complete: bool,
    /// Length up to the last newline, and what follows it.
    end: u64,
    tail: u64,
    good: u64,
    damaged: Vec<u64>,
    /// The numbers of the first readable line, and whether a later one has others.
    numbers: Option<(u64, u64)>,
    moved: bool,
}

impl Loaded {
    /// The file is a header cut while being written, or nothing: no number was in it.
    fn barely_started(&self) -> bool {
        self.good == 0 && self.damaged.is_empty() && self.end + self.tail < HEADER_BYTES
    }

    /// Whether the file holds text that nothing else may hold.
    fn unreadable(&self) -> bool {
        !self.damaged.is_empty() || (self.good == 0 && !self.barely_started())
    }

    /// Whether something was appended to the file after its snapshot. A snapshot being
    /// written repeats the same two numbers on every line, and its history is a copy of what
    /// the older file holds.
    fn used_after(&self, older: &Index) -> bool {
        self.moved
            || self.state.steps.iter().any(|(key, step)| {
                older
                    .steps
                    .get(key)
                    .is_none_or(|known| known.places.len() < step.places.len())
            })
    }
}

pub(crate) fn open(dir: &Path) -> Result<Opened, Error> {
    // Every file is read before any is touched: a newer version must leave them all as found.
    let mut files = generations(dir)?
        .into_iter()
        .map(|generation| load(dir, generation))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut counters = Index::default();
    for file in &mut files {
        // A file with no readable line at all may have held any number.
        if file.good == 0 && !file.barely_started() {
            file.state.lose(file.tail);
        }
        counters.advance(file.state.revision, file.state.id);
    }
    // A file without a single readable line is set aside whole, never repaired.
    let chosen = files.iter().rposition(|file| file.complete).or_else(|| {
        files
            .iter()
            .position(|file| file.good > 0 || file.barely_started())
    });

    let mut problems = Vec::new();
    // The chosen file has its whole snapshot and no damaged line: nothing is missing from it.
    let mut whole = false;
    let mut old_format = false;
    let (journal, generation, state, damaged) = match chosen {
        Some(index) => {
            let file = files.remove(index);
            let mut journal = Journal::open(&file::path(dir, file.generation))?;
            whole = file.complete && file.damaged.is_empty();
            old_format = file.end > 0 && file.version != Some(VERSION);
            // Numbers that are not in any line of this file yet.
            let behind = counters.revision > file.state.revision || counters.id > file.state.id;
            let mut state = file.state;
            if file.good > 0 {
                state.lose(file.tail);
            }
            state.advance(counters.revision, counters.id);
            problems.extend(
                file.damaged
                    .iter()
                    .map(|&offset| Problem::DamagedLine { offset }),
            );
            if file.tail > 0 {
                problems.push(Problem::IncompleteLine { bytes: file.tail });
            }
            if file.end == 0 {
                journal.truncate(0)?;
                start(&mut journal, &state)?;
            } else if file.tail > 0 {
                let mark = file::encode(&state.entry(Record::Mark))?;
                journal.replace_tail(file.end, &mark)?;
            } else if behind {
                journal.append(&file::encode(&state.entry(Record::Mark))?, true)?;
            }
            (journal, file.generation, state, !file.damaged.is_empty())
        }
        None => {
            let generation = files
                .last()
                .map_or(Some(1), |file| file.generation.checked_add(1))
                .ok_or(Error::Exhausted)?;
            let mut journal = Journal::create(&file::path(dir, generation))?;
            start(&mut journal, &counters)?;
            file::sync_folder(dir);
            (journal, generation, counters, false)
        }
    };
    for file in files {
        // A rewrite that did not reach its end holds nothing that a whole older file lacks,
        // however damaged. One that was in use lost that end later, and does.
        let leftover = whole && file.generation > generation && !file.used_after(&state);
        // While the chosen file has holes, another one may be the only copy of what fell in them.
        let keep = damaged || (file.unreadable() && !leftover);
        dispose(dir, file.generation, keep, &mut problems);
    }
    Ok(Opened {
        journal,
        state,
        generation,
        damaged,
        old_format,
        problems,
    })
}

/// The header and the end of an empty snapshot.
fn start(journal: &mut Journal, state: &Index) -> Result<(), Error> {
    let mut lines = file::header(state.revision, state.id)?;
    lines.push_str(&file::encode(&state.entry(Record::Complete))?);
    journal.append(&lines, true)?;
    Ok(())
}

/// Removes a file that was replaced, or sets it aside under a name never used before: an
/// existing file is not renamed over.
pub(crate) fn dispose(dir: &Path, generation: u64, keep: bool, problems: &mut Vec<Problem>) {
    let path = file::path(dir, generation);
    let name = || format!("store-{generation}.log");
    if keep {
        let mut aside = format!("store-{generation}.damaged");
        let mut number = 0_u32;
        while dir.join(&aside).exists() {
            number += 1;
            aside = format!("store-{generation}.{number}.damaged");
        }
        match fs::rename(&path, dir.join(&aside)) {
            Ok(()) => problems.push(Problem::Preserved { file: aside }),
            Err(_) => problems.push(Problem::NotRemoved { file: name() }),
        }
    } else if fs::remove_file(&path).is_err() {
        problems.push(Problem::NotRemoved { file: name() });
    }
}

/// The numbers of the files of the store, lowest first. Anything else in the folder is ignored.
pub(crate) fn generations(dir: &Path) -> io::Result<Vec<u64>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let number = entry.file_name().to_str().and_then(|name| {
            let number: u64 = name
                .strip_prefix("store-")?
                .strip_suffix(".log")?
                .parse()
                .ok()?;
            (name == format!("store-{number}.log")).then_some(number)
        });
        if let Some(number) = number
            && entry.file_type()?.is_file()
        {
            found.push(number);
        }
    }
    found.sort_unstable();
    Ok(found)
}

fn load(dir: &Path, generation: u64) -> Result<Loaded, Error> {
    let mut reader = BufReader::new(File::open(file::path(dir, generation))?);
    let mut buffer = Vec::new();
    let mut loaded = Loaded {
        generation,
        version: None,
        state: Index::default(),
        complete: false,
        end: 0,
        tail: 0,
        good: 0,
        damaged: Vec::new(),
        numbers: None,
        moved: false,
    };
    loop {
        match line::read(&mut reader, &mut buffer)? {
            Next::End => break,
            Next::Tail { size } => {
                // Whether this loses anything depends on which file is chosen.
                loaded.tail = size;
                break;
            }
            Next::Line { size, short } => {
                let json = short.then(|| line::decode(&buffer)).flatten();
                if loaded.end == 0 {
                    loaded.version = version(json)?;
                }
                match json.and_then(|json| serde_json::from_slice::<Entry>(json).ok()) {
                    Some(entry) => {
                        loaded.good += 1;
                        let numbers = (entry.revision, entry.id);
                        loaded.moved |= *loaded.numbers.get_or_insert(numbers) != numbers;
                        loaded.complete |= matches!(entry.record, Record::Complete);
                        let place = Place {
                            offset: loaded.end,
                            len: buffer.len() + 1,
                        };
                        loaded.state.apply(entry, place);
                    }
                    None => {
                        loaded.damaged.push(loaded.end);
                        loaded.state.lose(size);
                    }
                }
                loaded.end += size;
            }
        }
    }
    Ok(loaded)
}

/// A newer format may change everything but the first line, so only that much is assumed.
fn version(json: Option<&[u8]>) -> Result<Option<u32>, Error> {
    #[derive(serde::Deserialize)]
    struct First {
        record: Kind,
    }
    #[derive(serde::Deserialize)]
    struct Kind {
        header: Header,
    }
    #[derive(serde::Deserialize)]
    struct Header {
        version: u32,
    }
    match json.and_then(|json| serde_json::from_slice::<First>(json).ok()) {
        Some(first) if first.record.header.version > VERSION => Err(Error::NewerVersion {
            version: first.record.header.version,
        }),
        first => Ok(first.map(|first| first.record.header.version)),
    }
}
