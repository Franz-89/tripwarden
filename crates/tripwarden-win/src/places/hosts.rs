//! The lines of the `hosts` file, read in a stream: the file can be as long as anyone likes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::time::{Duration, Instant};

use tripwarden_core::{Change, HostsEntry, Unexamined, UserScope};
use tripwarden_rules::hosts_entry_site;

use super::proxy::loose_ipv4;
use super::{Found, Known};
use crate::digest::digest;

/// The longest file read.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Most lines kept for one site, as many as the service remembers, and most memory all of them
/// take. A real file has few: beyond this the file counts as too large, and nothing that was
/// kept is told as removed.
const MAX_LINES: usize = 256;
const MAX_KEPT_BYTES: usize = 4 * 1024 * 1024;
/// Most lines remembered as already told.
const MAX_TOLD: usize = 100_000;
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

/// The lines of `file` that are about a site that `site` names, one for each name of a line,
/// each once. When there are more than are kept, those never told come first, so that each is
/// told once, then those held, so that what is held does not change from one reading to the next.
pub(super) fn scan(
    file: impl Read,
    site: impl Fn(&HostsEntry) -> Option<&'static str>,
    memory: &Memory,
) -> io::Result<Reading> {
    let mut words = Words::new(&site, memory);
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
    let mut full = words.full || total > MAX_FILE_BYTES;
    let mut ranked: [Vec<HostsEntry>; 3] = Default::default();
    for of_site in words.found.into_values() {
        let mut room = MAX_LINES;
        for (mut lines, ranked) in of_site.lines.into_iter().zip(&mut ranked) {
            full |= lines.len() > room;
            lines.truncate(room);
            room -= lines.len();
            ranked.append(&mut lines);
        }
    }
    let mut bytes = 0;
    let mut lines: Vec<HostsEntry> = ranked.into_iter().flatten().collect();
    lines.retain(|line| {
        let fits = bytes + size(line) <= MAX_KEPT_BYTES;
        full |= !fits;
        if fits {
            bytes += size(line);
        }
        fits
    });
    lines.sort_by(|a, b| (&a.address, &a.host).cmp(&(&b.address, &b.host)));
    Ok(Reading {
        lines,
        unread: full.then_some(Unexamined::TooLarge),
    })
}

/// Stands for what a line says, as the service tells lines apart: whatever the case and the
/// final dot of the name.
fn said(line: &HostsEntry) -> u64 {
    let host = line.host.trim().trim_end_matches('.');
    let address = line.address.trim().to_ascii_lowercase();
    digest(&(address, host.to_ascii_lowercase()))
}

/// What earlier readings leave to the next one, as [`said`] digests.
#[derive(Debug, Clone, Default)]
pub(super) struct Memory {
    told: HashSet<u64>,
    held: HashSet<u64>,
}

/// The site whose lines share one limit.
fn site_of(line: &HostsEntry) -> String {
    hosts_entry_site(line).map_or_else(|| line.key(), str::to_owned)
}

/// The lines of one site found in a file.
#[derive(Default)]
struct OfSite {
    /// Never told, held, and told but no longer held.
    lines: [Vec<HostsEntry>; 3],
    /// What those kept say.
    kept: HashSet<u64>,
}

struct Words<'a> {
    site: &'a dyn Fn(&HostsEntry) -> Option<&'static str>,
    memory: &'a Memory,
    word: Vec<u8>,
    long: bool,
    comment: bool,
    /// `None` before the first word; `Some(None)` when that is no address.
    address: Option<Option<String>>,
    found: BTreeMap<&'static str, OfSite>,
    /// A site had more lines than are kept.
    full: bool,
}

impl<'a> Words<'a> {
    fn new(site: &'a dyn Fn(&HostsEntry) -> Option<&'static str>, memory: &'a Memory) -> Self {
        Self {
            site,
            memory,
            word: Vec::new(),
            long: false,
            comment: false,
            address: None,
            found: BTreeMap::new(),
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
                if let Some(site) = (self.site)(&entry) {
                    self.keep(site, entry);
                }
            }
            Some(_) => {}
        }
    }

    fn keep(&mut self, site: &'static str, entry: HostsEntry) {
        let of_site = self.found.entry(site).or_default();
        let said = said(&entry);
        if of_site.kept.contains(&said) {
            return;
        }
        let rank = if !self.memory.told.contains(&said) {
            0
        } else if self.memory.held.contains(&said) {
            1
        } else {
            2
        };
        let lines = &mut of_site.lines[rank];
        if lines.len() >= MAX_LINES {
            self.full = true;
            return;
        }
        of_site.kept.insert(said);
        lines.push(entry);
    }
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
    memory: Memory,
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
    pub(super) fn memory(&self) -> &Memory {
        &self.memory
    }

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
                // What was kept stays, as far as there is room beside what was read now.
                if !lines.is_empty() {
                    self.keep_beside(&mut lines);
                }
            }
            None => {
                if let Some((reason, _)) = self.unread.take() {
                    changes.push(HostsChange::Unread(Change::Removed, reason));
                }
            }
        }
        // Nothing was read of a file that gave no line.
        if unread.is_none() || !lines.is_empty() {
            let known: HashSet<HostsEntry> = self.lines.items().iter().cloned().collect();
            let told = self.lines.update(lines, &[UserScope::Machine], |_| false);
            self.memory.held = self.lines.items().iter().map(said).collect();
            if self.memory.told.len() > MAX_TOLD {
                self.memory.told.clear();
            }
            self.memory.told.extend(&self.memory.held);
            changes.extend(told.into_iter().map(|(change, line)| {
                // One said again because another of its site went is not new.
                let change = match change {
                    Change::Added if known.contains(&line) => Change::Present,
                    change => change,
                };
                HostsChange::Line(change, line)
            }));
        }
        changes
    }

    /// Adds to `lines`, read in part, those kept before that fit with them: the others are
    /// forgotten without being told as removed, for nothing says they left the file.
    fn keep_beside(&mut self, lines: &mut Vec<HostsEntry>) {
        let mut of_site: HashMap<String, usize> = HashMap::new();
        let mut bytes = 0;
        for line in lines.iter() {
            *of_site.entry(site_of(line)).or_default() += 1;
            bytes += size(line);
        }
        let read: HashSet<u64> = lines.iter().map(said).collect();
        let mut forgotten = HashSet::new();
        for line in self.lines.items() {
            if read.contains(&said(line)) {
                continue;
            }
            let count = of_site.entry(site_of(line)).or_default();
            if *count < MAX_LINES && bytes + size(line) <= MAX_KEPT_BYTES {
                *count += 1;
                bytes += size(line);
                lines.push(line.clone());
            } else {
                forgotten.insert(line.clone());
            }
        }
        self.lines.forget(|line| forgotten.contains(line));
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
        let site = |entry: &HostsEntry| {
            let matters =
                entry.host == "localhost" || entry.host != "skip" && entry.host.contains('.');
            matters.then_some("a site")
        };
        scan(text, site, &Memory::default()).expect("read")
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
        let found = scan(endless, |_| None, &Memory::default()).expect("read");
        assert_eq!(found.unread, Some(Unexamined::TooLarge));

        let many: String = (0..200_000)
            .map(|n| format!("1.2.3.4 h{n}.com\n"))
            .collect();
        let found = read(many.as_bytes());
        assert_eq!(found.unread, Some(Unexamined::TooLarge));
        assert!(found.lines.iter().map(size).sum::<usize>() <= MAX_KEPT_BYTES);
    }

    /// Every name under `example.com` or `example.org` is about that site.
    fn listed(entry: &HostsEntry) -> Option<&'static str> {
        let host = entry.host.trim_end_matches('.').to_ascii_lowercase();
        ["example.com", "example.org"]
            .into_iter()
            .find(|site| host.ends_with(site))
    }

    #[test]
    fn every_line_that_matters_is_read_once() {
        let text = b"0.0.0.0 a.example.com b.example.com\n\
            9.9.9.9 a.example.com\n\
            9.9.9.9 A.Example.com.\n\
            9.9.9.9 other.net\n";
        let found = scan(&text[..], listed, &Memory::default()).expect("read");
        assert_eq!(
            found.lines,
            [
                line("0.0.0.0", "a.example.com"),
                line("0.0.0.0", "b.example.com"),
                line("9.9.9.9", "a.example.com")
            ]
        );
        assert_eq!(found.unread, None);
    }

    #[test]
    fn past_the_lines_of_a_site_those_never_told_go_first() {
        let file = |count: usize| -> String {
            let lines = (0..count).map(|n| format!("1.2.3.4 h{n:04}.example.com\n"));
            lines.chain(["5.6.7.8 example.org\n".to_owned()]).collect()
        };
        let read = |known: &KnownHosts, text: &str| {
            scan(text.as_bytes(), listed, known.memory()).expect("read")
        };
        let new = |changes: Vec<HostsChange>| -> Vec<String> {
            changes
                .into_iter()
                .filter_map(|change| match change {
                    HostsChange::Line(Change::Present | Change::Added, line) => Some(line.host),
                    HostsChange::Line(Change::Removed, line) => panic!("{}", line.host),
                    HostsChange::Unread(..) => None,
                })
                .collect()
        };
        let mut known = KnownHosts::default();
        let now = Instant::now();
        let first = read(&known, &file(MAX_LINES + 10));
        assert_eq!(first.unread, Some(Unexamined::TooLarge));
        assert_eq!(first.lines.len(), MAX_LINES + 1);
        assert_eq!(new(known.update(first, now)).len(), MAX_LINES + 1);
        // The ten that did not fit are told at the next reading, and then nothing more.
        let second = read(&known, &file(MAX_LINES + 10));
        let told = new(known.update(second, now));
        assert_eq!(told.len(), 10);
        assert_eq!(told[0], format!("h{MAX_LINES:04}.example.com"));
        for _ in 0..3 {
            let again = read(&known, &file(MAX_LINES + 10));
            assert_eq!(new(known.update(again, now)), Vec::<String>::new());
        }
        assert_eq!(known.lines.items().len(), MAX_LINES + 1);
    }

    #[test]
    fn lines_said_again_after_a_removal_are_not_new() {
        let reading = |lines: &[HostsEntry]| Reading {
            lines: lines.to_vec(),
            unread: None,
        };
        let [a, b] = [
            line("1.2.3.4", "a.kaspersky.com"),
            line("1.2.3.4", "b.kaspersky.com"),
        ];
        let mut known = KnownHosts::default();
        known.update(reading(&[a.clone(), b.clone()]), Instant::now());
        assert_eq!(
            known.update(reading(std::slice::from_ref(&b)), Instant::now()),
            [
                HostsChange::Line(Change::Removed, a),
                HostsChange::Line(Change::Present, b)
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

    #[test]
    fn a_line_is_told_apart_with_a_key_nobody_knows() {
        let mut plain = std::hash::DefaultHasher::new();
        std::hash::Hash::hash("0.0.0.0", &mut plain);
        std::hash::Hash::hash("a.invalid", &mut plain);
        let known = std::hash::Hasher::finish(&plain);
        assert_ne!(said(&line("0.0.0.0", "a.invalid")), known);
    }
}
