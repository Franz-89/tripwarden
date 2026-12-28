//! The lines of the `hosts` file, read in a stream: the file can be as long as anyone likes.

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::time::{Duration, Instant};

use tripwarden_core::{Change, HostsEntry, Unexamined, UserScope};

use super::Known;
use super::proxy::loose_ipv4;

/// The longest file read.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Most memory the lines that matter may take. A real file has few: beyond this the file
/// counts as too large, and the lines kept are not taken back.
const MAX_KEPT_BYTES: usize = 4 * 1024 * 1024;
/// Longest word of a line that can be an address or a name.
const MAX_WORD_BYTES: usize = 256;
/// A file that stays unread is said to be at most this often.
const SAID_AGAIN: Duration = Duration::from_secs(60);

/// What one reading of the file found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reading {
    pub lines: Vec<HostsEntry>,
    /// Why the file, or the rest of it, was not read.
    pub unread: Option<Unexamined>,
}

impl Reading {
    pub(super) fn unread(reason: Unexamined) -> Self {
        Self {
            lines: Vec::new(),
            unread: Some(reason),
        }
    }
}

/// The lines of `file` that `matters` accepts, one for each name of a line, each once.
pub(super) fn scan(file: impl Read, matters: impl Fn(&HostsEntry) -> bool) -> io::Result<Reading> {
    let mut words = Words::new(&matters);
    let mut file = file.take(MAX_FILE_BYTES + 1);
    let mut chunk = vec![0; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        let mut bytes = &chunk[..read];
        if total == 0 {
            // Not a form this can follow, so nobody can say what it sends where.
            if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
                return Ok(Reading::unread(Unexamined::Unreadable));
            }
            bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        }
        total += read as u64;
        for &byte in bytes {
            words.push(byte);
        }
    }
    words.end_line();
    let full = words.full || total > MAX_FILE_BYTES;
    let mut lines: Vec<(String, String)> = words.found.into_values().collect();
    lines.sort();
    let lines = lines.into_iter();
    Ok(Reading {
        lines: lines
            .map(|(address, host)| HostsEntry { address, host })
            .collect(),
        unread: full.then_some(Unexamined::TooLarge),
    })
}

struct Words<'a> {
    matters: &'a dyn Fn(&HostsEntry) -> bool,
    word: Vec<u8>,
    long: bool,
    comment: bool,
    /// `None` before the first word; `Some(None)` when that is no address.
    address: Option<Option<String>>,
    /// One line for each listed site and kind: by the name of the site and whether the line
    /// only blocks it, the lowest address and host.
    found: BTreeMap<(String, bool), (String, String)>,
    bytes: usize,
    full: bool,
}

impl<'a> Words<'a> {
    fn new(matters: &'a dyn Fn(&HostsEntry) -> bool) -> Self {
        Self {
            matters,
            word: Vec::new(),
            long: false,
            comment: false,
            address: None,
            found: BTreeMap::new(),
            bytes: 0,
            full: false,
        }
    }

    fn push(&mut self, byte: u8) {
        match byte {
            b'\n' => self.end_line(),
            _ if self.comment => {}
            b'#' => {
                self.end_word();
                self.comment = true;
            }
            b' ' | b'\t' | b'\r' | 0x0B | 0x0C | 0 => self.end_word(),
            _ if self.word.len() < MAX_WORD_BYTES => self.word.push(byte),
            _ => self.long = true,
        }
    }

    fn end_line(&mut self) {
        self.end_word();
        self.comment = false;
        self.address = None;
    }

    fn end_word(&mut self) {
        let long = std::mem::take(&mut self.long);
        if self.word.is_empty() {
            return;
        }
        let word = String::from_utf8_lossy(&self.word).into_owned();
        self.word.clear();
        match &self.address {
            None => {
                self.address = Some((!long && is_address(&word)).then_some(word));
            }
            Some(Some(address)) if !long => {
                let entry = HostsEntry {
                    address: address.clone(),
                    host: word,
                };
                if (self.matters)(&entry) {
                    self.keep(entry);
                }
            }
            Some(_) => {}
        }
    }

    fn keep(&mut self, entry: HostsEntry) {
        let size = size(&entry);
        let key = (site(&entry, self.matters), entry.blocks());
        let pair = (entry.address, entry.host);
        if let Some(kept) = self.found.get_mut(&key) {
            if pair < *kept {
                *kept = pair;
            }
            return;
        }
        if self.bytes + size > MAX_KEPT_BYTES {
            self.full = true;
            return;
        }
        self.bytes += size;
        self.found.insert(key, pair);
    }
}

/// The listed site of a line that matters: the shortest end of its name that still does. No
/// listed site is part of another, and every line of one says the same to the rules.
fn site(entry: &HostsEntry, matters: &dyn Fn(&HostsEntry) -> bool) -> String {
    let host = entry.host.trim_end_matches('.').to_ascii_lowercase();
    let mut shortest = host.as_str();
    let mut under = HostsEntry {
        address: entry.address.clone(),
        host: String::new(),
    };
    for (at, _) in host.match_indices('.') {
        host[at + 1..].clone_into(&mut under.host);
        if matters(&under) {
            shortest = &host[at + 1..];
        }
    }
    shortest.to_owned()
}

fn size(entry: &HostsEntry) -> usize {
    size_of::<HostsEntry>() + entry.address.len() + entry.host.len()
}

/// Whether Windows would take a line that starts with `word`; with any other it does nothing.
fn is_address(word: &str) -> bool {
    let address = word.split_once('%').map_or(word, |(address, _)| address);
    address.parse::<std::net::Ipv6Addr>().is_ok() || loose_ipv4(address).is_some()
}

/// What is known of the file.
#[derive(Default)]
pub(super) struct KnownHosts {
    pub lines: Known<HostsEntry>,
    /// Why it was last said to be unread, and when.
    unread: Option<(Unexamined, Instant)>,
}

/// What to tell of the file.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostsChange {
    Line(Change, HostsEntry),
    Unread(Change, Unexamined),
}

impl KnownHosts {
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(super) fn unread(&self) -> Option<Unexamined> {
        self.unread.map(|(reason, _)| reason)
    }

    pub(super) fn update(&mut self, reading: Reading, now: Instant) -> Vec<HostsChange> {
        let Reading { mut lines, unread } = reading;
        let mut changes = Vec::new();
        match unread {
            Some(reason) => {
                let due = self
                    .unread
                    .is_none_or(|(_, said)| now.saturating_duration_since(said) >= SAID_AGAIN);
                if due {
                    let change = match (self.unread, self.lines.read) {
                        (None, false) => Change::Present,
                        _ => Change::Added,
                    };
                    self.unread = Some((reason, now));
                    changes.push(HostsChange::Unread(change, reason));
                }
                // What is already kept takes its share of the room.
                let mut room = MAX_KEPT_BYTES;
                let known: std::collections::HashSet<&HostsEntry> =
                    self.lines.items().iter().collect();
                room = room.saturating_sub(known.iter().map(|line| size(line)).sum());
                lines.retain(|line| {
                    let fits = !known.contains(line) && size(line) <= room;
                    if fits {
                        room -= size(line);
                    }
                    fits
                });
            }
            None => {
                if let Some((reason, _)) = self.unread.take() {
                    changes.push(HostsChange::Unread(Change::Removed, reason));
                }
            }
        }
        // Nothing was read of a file that gave no line.
        if unread.is_none() || !lines.is_empty() {
            let told = self
                .lines
                .update(lines, &[UserScope::Machine], |_| unread.is_some());
            changes.extend(
                told.into_iter()
                    .map(|(change, line)| HostsChange::Line(change, line)),
            );
        }
        changes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(address: &str, host: &str) -> HostsEntry {
        HostsEntry {
            address: address.to_owned(),
            host: host.to_owned(),
        }
    }

    fn read(text: &[u8]) -> Reading {
        let matters = |entry: &HostsEntry| {
            entry.host == "localhost" || entry.host != "skip" && entry.host.contains('.')
        };
        scan(text, matters).expect("read")
    }

    #[test]
    fn each_name_of_a_line_with_an_address_is_read() {
        let text = b"\xEF\xBB\xBF127.0.0.1 localhost a.com# b.com\r\n\
            # 1.2.3.4 comment.com\n\
            \t::1%1\tc.com  skip c.com\r\n\
            nonsense d.com\n\
            1.2.3.4\n\
            127.1 e.com";
        let found = read(text);
        assert_eq!(found.unread, None);
        let mut expected = vec![
            line("127.0.0.1", "a.com"),
            line("127.0.0.1", "localhost"),
            line("127.1", "e.com"),
            line("::1%1", "c.com"),
        ];
        expected.sort_by(|a, b| (&a.address, &a.host).cmp(&(&b.address, &b.host)));
        assert_eq!(found.lines, expected);
    }

    #[test]
    fn words_and_files_that_are_too_long_do_not_grow_the_memory() {
        let mut text = b"1.2.3.4 ".to_vec();
        text.extend(vec![b'a'; 5 * MAX_WORD_BYTES]);
        text.extend(b" good.com\n");
        assert_eq!(read(&text).lines, [line("1.2.3.4", "good.com")]);

        let endless = io::repeat(b' ');
        let found = scan(endless, |_| true).expect("read");
        assert_eq!(found.unread, Some(Unexamined::TooLarge));

        let many: String = (0..200_000)
            .map(|n| format!("1.2.3.4 h{n}.com\n"))
            .collect();
        let found = read(many.as_bytes());
        assert_eq!(found.unread, Some(Unexamined::TooLarge));
        assert!(found.lines.iter().map(size).sum::<usize>() <= MAX_KEPT_BYTES);
    }

    #[test]
    fn one_line_for_each_listed_site_and_kind() {
        let listed = |entry: &HostsEntry| {
            let host = entry.host.to_ascii_lowercase();
            host == "example.com" || host.ends_with(".example.com")
        };
        let text: String = (0..1000)
            .map(|n| {
                format!(
                    "0.0.0.0 h{n}.example.com\n9.9.9.{} A.Example.com\n",
                    n % 200
                )
            })
            .collect();
        let found = scan(text.as_bytes(), listed).expect("read");
        assert_eq!(
            found.lines,
            [
                line("0.0.0.0", "h0.example.com"),
                line("9.9.9.0", "A.Example.com")
            ]
        );
    }

    #[test]
    fn a_file_in_another_form_is_unread() {
        let text = [0xFF, 0xFE, b'1', 0];
        assert_eq!(read(&text), Reading::unread(Unexamined::Unreadable));
    }

    #[test]
    fn an_unread_file_is_said_once_a_minute_and_takes_nothing_back() {
        let start = Instant::now();
        let after = |seconds| start + Duration::from_secs(seconds);
        let reading = |lines: &[HostsEntry]| Reading {
            lines: lines.to_vec(),
            unread: None,
        };
        let held = || Reading::unread(Unexamined::Held);
        let a = line("1.2.3.4", "a.com");
        let mut known = KnownHosts::default();
        assert_eq!(
            known.update(held(), start),
            [HostsChange::Unread(Change::Present, Unexamined::Held)]
        );
        assert_eq!(
            known.update(reading(std::slice::from_ref(&a)), after(1)),
            [
                HostsChange::Unread(Change::Removed, Unexamined::Held),
                HostsChange::Line(Change::Present, a.clone())
            ]
        );
        let again = [HostsChange::Unread(Change::Added, Unexamined::Held)];
        assert_eq!(known.update(held(), after(2)), again);
        assert_eq!(known.update(held(), after(30)), []);
        assert_eq!(known.update(held(), after(62)), again);
        assert_eq!(
            known.update(reading(&[]), after(63)),
            [
                HostsChange::Unread(Change::Removed, Unexamined::Held),
                HostsChange::Line(Change::Removed, a)
            ]
        );
    }
}
